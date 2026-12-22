[![Go Report Card](https://goreportcard.com/badge/github.com/dogasantos/prefixcheck)](https://goreportcard.com/report/github.com/dogasantos/prefixcheck)

# prefixcheck

Match a list of IP addresses against a list of CIDR prefixes and report which addresses fall inside which networks.

## What it does

Given a file of CIDR prefixes and a file of IP addresses, prefixcheck computes membership using the standard library `net/netip`. It works with IPv4 and IPv6, deduplicates its output, and offers three reporting modes plus a single-address classifier. In recon work it answers the question of which harvested IP addresses belong to a set of owned network ranges.

Features:

- IPv4 and IPv6 support.
- Three membership modes: `ip`, `cidr`, `both`.
- Single-address classification: public, private, loopback, reserved, invalid.
- Deduplicated output on stdout; diagnostics on stderr.
- Reads prefixes or targets from stdin with `-`.
- Standard library only, no external dependencies.

## Install

```
go install github.com/dogasantos/prefixcheck/cmd/prefixcheck@latest
```

## Build from source

```
git clone https://github.com/dogasantos/prefixcheck
cd prefixcheck
go build ./cmd/prefixcheck
```

## Usage

```
prefixcheck -p PREFIXES -t TARGETS [-m ip|cidr|both] [-v]
prefixcheck -r IP
```

Flags:

- `-p FILE` file with CIDR prefixes, one per line. `-` reads from stdin.
- `-t FILE` file with target IP addresses, one per line. `-` reads from stdin.
- `-r IP` classify a single IP address and print `IP:label`.
- `-m MODE` output mode, one of `ip`, `cidr`, `both`. Default `ip`.
- `-i` print version information.
- `-v` verbose diagnostics on stderr.

Modes:

- `ip` prints each target IP that falls inside at least one prefix, once.
- `cidr` prints each prefix that contains at least one target IP, once.
- `both` prints each unique `ip,prefix` pair.

Classification labels:

- `public` globally routable unicast address.
- `private` RFC 1918 range or IPv6 unique local address.
- `loopback` loopback address.
- `reserved` multicast, unspecified, link-local, documentation, or any other non-global address.
- `invalid` the string is not a valid IP address.

## Example

Using the sample files in this repository:

```
$ cat prefix.sample
192.168.1.0/24
10.0.0.0/24
172.16.0.0/17

$ prefixcheck -p prefix.sample -t ips.sample -m ip
192.168.1.240
10.0.0.22
172.16.45.1
172.16.43.1
172.16.47.1
172.16.49.240
```

In `cidr` mode the same inputs report every prefix that matched:

```
$ prefixcheck -p prefix.sample -t ips.sample -m cidr
192.168.1.0/24
10.0.0.0/24
172.16.0.0/17
```

Classify a single address:

```
$ prefixcheck -r 8.8.8.8
8.8.8.8:public

$ prefixcheck -r 10.0.0.22
10.0.0.22:private
```

Read targets from stdin:

```
$ cat ips.sample | prefixcheck -p prefix.sample -t - -m both
```

## Credits and license

Written and maintained by dogasantos.
