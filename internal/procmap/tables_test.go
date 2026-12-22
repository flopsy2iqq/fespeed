package procmap

import (
	"encoding/binary"
	"testing"
)

// tableBuf builds a raw *_OWNER_PID table: a DWORD entry count followed by
// count rows of rowSize bytes, each filled by fill.
func tableBuf(count, rowSize int, fill func(row []byte, i int)) []byte {
	buf := make([]byte, 4+count*rowSize)
	binary.LittleEndian.PutUint32(buf, uint32(count))
	for i := 0; i < count; i++ {
		fill(buf[4+i*rowSize:4+(i+1)*rowSize], i)
	}
	return buf
}

// putPort stores port the way iphlpapi does: network byte order in the low
// 16 bits of a DWORD.
func putPort(b []byte, port uint16) {
	binary.BigEndian.PutUint16(b, port)
	b[2], b[3] = 0, 0
}

func TestParseTCP4Table(t *testing.T) {
	buf := tableBuf(2, tcp4RowSize, func(row []byte, i int) {
		state := uint32(tcpStateEstablished)
		if i == 1 {
			state = tcpStateListen
		}
		binary.LittleEndian.PutUint32(row[0:], state)
		putPort(row[8:], uint16(50000+i))
		putPort(row[16:], 443)
		binary.LittleEndian.PutUint32(row[20:], uint32(1000+i))
	})
	rows, err := parseTCP4Table(buf)
	if err != nil {
		t.Fatal(err)
	}
	want := []tableRow{{port: 50000, pid: 1000}, {port: 50001, pid: 1001, listen: true}}
	if len(rows) != len(want) {
		t.Fatalf("rows = %+v, want %+v", rows, want)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, rows[i], want[i])
		}
	}
}

func TestParseTCP6Table(t *testing.T) {
	buf := tableBuf(1, tcp6RowSize, func(row []byte, i int) {
		putPort(row[20:], 8080)
		putPort(row[44:], 1234)
		binary.LittleEndian.PutUint32(row[48:], tcpStateListen)
		binary.LittleEndian.PutUint32(row[52:], 77)
	})
	rows, err := parseTCP6Table(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0] != (tableRow{port: 8080, pid: 77, listen: true}) {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestParseUDP4Table(t *testing.T) {
	buf := tableBuf(1, udp4RowSize, func(row []byte, i int) {
		putPort(row[4:], 5353)
		binary.LittleEndian.PutUint32(row[8:], 42)
	})
	rows, err := parseUDP4Table(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0] != (tableRow{port: 5353, pid: 42}) {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestParseUDP6Table(t *testing.T) {
	buf := tableBuf(1, udp6RowSize, func(row []byte, i int) {
		putPort(row[20:], 3478)
		binary.LittleEndian.PutUint32(row[24:], 9)
	})
	rows, err := parseUDP6Table(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0] != (tableRow{port: 3478, pid: 9}) {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestParseTableRejectsTruncatedBuffer(t *testing.T) {
	full := tableBuf(3, udp4RowSize, func(row []byte, i int) {})
	for _, buf := range [][]byte{nil, {1, 0}, full[:len(full)-1]} {
		if _, err := parseUDP4Table(buf); err == nil {
			t.Errorf("parseUDP4Table(%d bytes): want error", len(buf))
		}
	}
}

func TestParseEmptyTable(t *testing.T) {
	rows, err := parseTCP4Table(tableBuf(0, tcp4RowSize, nil))
	if err != nil || len(rows) != 0 {
		t.Fatalf("rows = %+v, err = %v", rows, err)
	}
}

func TestBuildPortMap(t *testing.T) {
	m := buildPortMap(
		[]tableRow{
			{port: 1, pid: 0},                // TIME_WAIT rows have no owner
			{port: 2, pid: 20, listen: true}, // listener ...
			{port: 3, pid: 30},               // first owner wins ...
			{port: 3, pid: 31},               // ... over later rows of equal rank
			{port: 4, pid: 40, listen: true}, // a listener alone still counts
		},
		[]tableRow{
			{port: 2, pid: 21}, // ... loses to a connection on the same port
			{port: 5, pid: 50},
			{port: 3, pid: 32, listen: true}, // listener never overrides a connection
		},
	)
	want := map[uint16]uint32{2: 21, 3: 30, 4: 40, 5: 50}
	if len(m) != len(want) {
		t.Fatalf("map = %v, want %v", m, want)
	}
	for port, pid := range want {
		if m[port] != pid {
			t.Errorf("port %d -> %d, want %d", port, m[port], pid)
		}
	}
}

func TestExeBase(t *testing.T) {
	cases := map[string]string{
		`C:\Program Files\Steam\Steam.EXE`:                     "steam.exe",
		`\Device\HarddiskVolume3\Windows\System32\svchost.exe`: "svchost.exe",
		"Discord.exe":  "discord.exe",
		"/usr/bin/Foo": "foo",
		"":             "",
		`C:\dir\`:      "",
		"System":       "system",
	}
	for in, want := range cases {
		if got := exeBase(in); got != want {
			t.Errorf("exeBase(%q) = %q, want %q", in, got, want)
		}
	}
}
