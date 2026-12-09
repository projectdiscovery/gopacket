#!/bin/bash

set -ev

go test github.com/projectdiscovery/gopacket
go test github.com/projectdiscovery/gopacket/layers
go test github.com/projectdiscovery/gopacket/tcpassembly
go test github.com/projectdiscovery/gopacket/reassembly
go test github.com/projectdiscovery/gopacket/pcapgo
go test github.com/projectdiscovery/gopacket/pcap
sudo $(which go) test github.com/projectdiscovery/gopacket/routing
