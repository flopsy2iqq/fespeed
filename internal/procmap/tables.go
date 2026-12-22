package procmap

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Row layouts of the iphlpapi *_OWNER_PID tables. Every table starts with a
// DWORD entry count followed by the rows; all fields are DWORDs or byte
// arrays, so the rows are packed without padding.
const (
	tcp4RowSize = 24 // MIB_TCPROW_OWNER_PID
	tcp6RowSize = 56 // MIB_TCP6ROW_OWNER_PID
	udp4RowSize = 12 // MIB_UDPROW_OWNER_PID
	udp6RowSize = 28 // MIB_UDP6ROW_OWNER_PID

	tcpStateListen      = 2 // MIB_TCP_STATE_LISTEN
	tcpStateEstablished = 5 // MIB_TCP_STATE_ESTAB
)

// tableRow is the part of a socket table row procmap cares about.
type tableRow struct {
	port   uint16
	pid    uint32
	listen bool // a TCP listening socket
}

// rowLayout gives the byte offsets of the fields inside one row.
type rowLayout struct {
	size, port, pid int
	state           int // -1 when the table has no state column (UDP)
}

var (
	tcp4Layout = rowLayout{size: tcp4RowSize, state: 0, port: 8, pid: 20}
	tcp6Layout = rowLayout{size: tcp6RowSize, state: 48, port: 20, pid: 52}
	udp4Layout = rowLayout{size: udp4RowSize, state: -1, port: 4, pid: 8}
	udp6Layout = rowLayout{size: udp6RowSize, state: -1, port: 20, pid: 24}
)

func parseTCP4Table(buf []byte) ([]tableRow, error) { return parseTable(buf, tcp4Layout) }
func parseTCP6Table(buf []byte) ([]tableRow, error) { return parseTable(buf, tcp6Layout) }
func parseUDP4Table(buf []byte) ([]tableRow, error) { return parseTable(buf, udp4Layout) }
func parseUDP6Table(buf []byte) ([]tableRow, error) { return parseTable(buf, udp6Layout) }

func parseTable(buf []byte, l rowLayout) ([]tableRow, error) {
	if len(buf) < 4 {
		return nil, fmt.Errorf("procmap: parse table: buffer of %d bytes has no entry count", len(buf))
	}
	n := int(binary.LittleEndian.Uint32(buf))
	if n < 0 || n > (len(buf)-4)/l.size {
		return nil, fmt.Errorf("procmap: parse table: %d entries do not fit in %d bytes", n, len(buf))
	}
	rows := make([]tableRow, 0, n)
	for i := 0; i < n; i++ {
		row := buf[4+i*l.size : 4+(i+1)*l.size]
		r := tableRow{
			// The port is in network byte order in the low word of a DWORD.
			port: binary.BigEndian.Uint16(row[l.port:]),
			pid:  binary.LittleEndian.Uint32(row[l.pid:]),
		}
		if l.state >= 0 {
			r.listen = binary.LittleEndian.Uint32(row[l.state:]) == tcpStateListen
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// buildPortMap maps each local port to its owning PID. Rows without an owner
// (TIME_WAIT) are ignored; a connected socket wins over a listener on the
// same port, otherwise the first row wins.
func buildPortMap(tables ...[]tableRow) map[uint16]uint32 {
	m := make(map[uint16]uint32)
	listener := make(map[uint16]bool)
	for _, rows := range tables {
		for _, r := range rows {
			if r.pid == 0 {
				continue
			}
			if _, seen := m[r.port]; seen && (r.listen || !listener[r.port]) {
				continue
			}
			m[r.port] = r.pid
			listener[r.port] = r.listen
		}
	}
	return m
}

// exeBase returns the lower-case file name of an image path, accepting both
// Windows and slash separators.
func exeBase(path string) string {
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		path = path[i+1:]
	}
	return strings.ToLower(path)
}
