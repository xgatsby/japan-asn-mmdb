package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func main() {
	if len(os.Args) != 3 {
		panic("usage: writer input.tsv output.mmdb")
	}

	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: "GeoLite2-ASN",
		Description: map[string]string{
			"en": "Japan IPv4 ASN origin database from RIPE RIS BGP and Japan GeoIP consensus",
		},
		IPVersion:  4,
		RecordSize: 24,
	})
	if err != nil {
		panic(err)
	}

	f, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 65536), 1048576)
	count := 0

	for scanner.Scan() {
		fields := strings.SplitN(scanner.Text(), "\t", 3)
		if len(fields) != 3 {
			panic("invalid TSV")
		}

		_, network, err := net.ParseCIDR(fields[0])
		if err != nil {
			panic(err)
		}
		asn, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			panic(err)
		}
		if network.IP.To4() == nil {
			panic("non-IPv4 prefix")
		}

		record := mmdbtype.Map{
			"autonomous_system_number": mmdbtype.Uint32(asn),
		}
		if fields[2] != "" {
			record["autonomous_system_organization"] = mmdbtype.String(fields[2])
		}

		if err := w.Insert(network, record); err != nil {
			panic(err)
		}
		count++
	}

	if err := scanner.Err(); err != nil {
		panic(err)
	}
	if count < 10000 {
		panic(fmt.Sprintf("too few records: %d", count))
	}

	output, err := os.Create(os.Args[2])
	if err != nil {
		panic(err)
	}
	if _, err := w.WriteTo(output); err != nil {
		_ = output.Close()
		panic(err)
	}
	if err := output.Close(); err != nil {
		panic(err)
	}

	fmt.Printf("Wrote %d ASN records\n", count)
}
