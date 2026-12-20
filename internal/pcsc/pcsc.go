// SPDX-License-Identifier: AGPL-3.0-only

// Package pcsc talks to pcscd directly over its Unix socket, so neither a C
// compiler nor libpcsclite is needed. It can do only what sagxkarto needs:
// list readers, connect exclusively, transmit APDUs, disconnect.
//
// The messages follow winscard_msg.h of pcsc-lite. They are unchanged since
// protocol 4.4; 4.5 (pcsc-lite 2.3) only adds a command we do not use.
package pcsc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
)

const (
	cmdEstablishContext = 0x01
	cmdReleaseContext   = 0x02
	cmdConnect          = 0x04
	cmdDisconnect       = 0x06
	cmdTransmit         = 0x09
	cmdVersion          = 0x11
	cmdGetReadersState  = 0x12

	scopeSystem    = 2
	shareExclusive = 1
	protocolT0     = 1
	protocolT1     = 2
	leaveCard      = 0

	maxReaders      = 16  // PCSCLITE_MAX_READERS_CONTEXTS
	maxReaderName   = 128 // MAX_READERNAME
	maxAtr          = 33  // MAX_ATR_SIZE
	readerStateSize = maxReaderName + 3*4 + maxAtr + 3 + 2*4
	maxResponse     = 4 + 3 + 1<<16 + 3 + 2 // MAX_BUFFER_SIZE_EXTENDED
)

// Error is a PC/SC return value.
type Error uint32

const (
	SharingViolation Error = 0x8010000B
	ServiceStopped   Error = 0x8010001E
	NoSmartcard      Error = 0x8010000C
	RemovedCard      Error = 0x80100069
)

func (e Error) Error() string {
	names := map[Error]string{
		SharingViolation: "SCARD_E_SHARING_VIOLATION",
		ServiceStopped:   "SCARD_E_SERVICE_STOPPED",
		NoSmartcard:      "SCARD_E_NO_SMARTCARD",
		RemovedCard:      "SCARD_W_REMOVED_CARD",
	}
	if n, ok := names[e]; ok {
		return n
	}
	return fmt.Sprintf("PC/SC error 0x%08X", uint32(e))
}

// Socket is the path pcscd listens on; PCSCLITE_CSOCK_NAME overrides it as it
// does for libpcsclite.
func Socket() string {
	if s := os.Getenv("PCSCLITE_CSOCK_NAME"); s != "" {
		return s
	}
	return "/run/pcscd/pcscd.comm"
}

// Context is a connection to pcscd.
type Context struct {
	conn net.Conn
	id   uint32
}

// Connect establishes a context. We announce protocol 4.4; pcsc-lite 2.3
// insists on exactly 4.5, which looks the same to us, so we then try again
// with that.
func Connect() (*Context, error) {
	c, server, err := connect(4)
	if errors.Is(err, ServiceStopped) && server == 5 {
		c, _, err = connect(5)
	}
	return c, err
}

func connect(minor uint32) (*Context, uint32, error) {
	conn, err := net.Dial("unix", Socket())
	if err != nil {
		return nil, 0, fmt.Errorf("cannot reach pcscd (%w), is it installed and running?", err)
	}
	c := &Context{conn: conn}
	response, err := c.ask(cmdVersion, words(4, minor, 0), 12)
	if err != nil {
		conn.Close()
		return nil, 0, err
	}
	server := binary.LittleEndian.Uint32(response[4:])
	if err := result(response[8:]); err != nil {
		conn.Close()
		return nil, server, fmt.Errorf("pcscd speaks protocol %d.%d: %w",
			binary.LittleEndian.Uint32(response), server, err)
	}
	response, err = c.ask(cmdEstablishContext, words(scopeSystem, 0, 0), 12)
	if err == nil {
		err = result(response[8:])
	}
	if err != nil {
		conn.Close()
		return nil, server, err
	}
	c.id = binary.LittleEndian.Uint32(response[4:])
	return c, server, nil
}

// Close releases the context.
func (c *Context) Close() error {
	_, err := c.ask(cmdReleaseContext, words(c.id, 0), 8)
	c.conn.Close()
	return err
}

// Readers returns the names of the connected readers and whether a card is present.
func (c *Context) Readers() (map[string]bool, error) {
	response, err := c.ask(cmdGetReadersState, nil, maxReaders*readerStateSize)
	if err != nil {
		return nil, err
	}
	// SCARD_PRESENT in the reader state that pcscd shares; 0x0020 there is
	// SCARD_NEGOTIABLE, which is cleared once a client has set the protocol.
	const present = 0x0004
	readers := map[string]bool{}
	for i := 0; i < maxReaders; i++ {
		s := response[i*readerStateSize:]
		name := string(bytes.TrimRight(s[:maxReaderName], "\x00"))
		if name == "" {
			continue
		}
		state := binary.LittleEndian.Uint32(s[maxReaderName+4:])
		readers[name] = state&present != 0
	}
	return readers, nil
}

// Card is an exclusive connection to a card.
type Card struct {
	context  *Context
	handle   uint32
	protocol uint32
}

// Connect connects exclusively to the card in the reader.
func (c *Context) Connect(reader string) (*Card, error) {
	request := make([]byte, 4+maxReaderName+5*4)
	binary.LittleEndian.PutUint32(request, c.id)
	copy(request[4:4+maxReaderName-1], reader)
	rest := request[4+maxReaderName:]
	binary.LittleEndian.PutUint32(rest, shareExclusive)
	binary.LittleEndian.PutUint32(rest[4:], protocolT0|protocolT1)
	response, err := c.ask(cmdConnect, request, len(request))
	if err != nil {
		return nil, err
	}
	rest = response[4+maxReaderName:]
	if err := result(rest[16:]); err != nil {
		return nil, err
	}
	return &Card{
		context:  c,
		handle:   binary.LittleEndian.Uint32(rest[8:]),
		protocol: binary.LittleEndian.Uint32(rest[12:]),
	}, nil
}

// Disconnect ends the connection and leaves the card as it is.
func (k *Card) Disconnect() error {
	response, err := k.context.ask(cmdDisconnect, words(k.handle, leaveCard, 0), 12)
	if err != nil {
		return err
	}
	return result(response[8:])
}

// Transmit sends an APDU and returns the response including the status word.
func (k *Card) Transmit(apdu []byte) ([]byte, error) {
	c := k.context
	head := words(k.handle, k.protocol, 8, uint32(len(apdu)), 0, 0, maxResponse, 0)
	if err := c.send(cmdTransmit, append(head, apdu...), len(head)); err != nil {
		return nil, err
	}
	response := make([]byte, len(head))
	if _, err := io.ReadFull(c.conn, response); err != nil {
		return nil, err
	}
	if err := result(response[28:]); err != nil {
		return nil, err
	}
	data := make([]byte, binary.LittleEndian.Uint32(response[24:]))
	if _, err := io.ReadFull(c.conn, data); err != nil {
		return nil, err
	}
	return data, nil
}

// send writes the header (size of the struct part, command) and the content.
func (c *Context) send(command uint32, content []byte, size int) error {
	_, err := c.conn.Write(append(words(uint32(size), command), content...))
	return err
}

func (c *Context) ask(command uint32, content []byte, responseLength int) ([]byte, error) {
	if err := c.send(command, content, len(content)); err != nil {
		return nil, err
	}
	response := make([]byte, responseLength)
	if _, err := io.ReadFull(c.conn, response); err != nil {
		return nil, fmt.Errorf("pcscd closed the connection: %w", err)
	}
	return response, nil
}

func words(values ...uint32) []byte {
	b := make([]byte, 4*len(values))
	for i, v := range values {
		binary.LittleEndian.PutUint32(b[4*i:], v)
	}
	return b
}

func result(b []byte) error {
	if rv := binary.LittleEndian.Uint32(b); rv != 0 {
		return Error(rv)
	}
	return nil
}
