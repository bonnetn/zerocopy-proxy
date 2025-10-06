# KTLS Splicing Proxy

An experimental and crude HTTP proxy that demonstrates TLS splicing using Kernel TLS (kTLS) and the `splice()` system call.

## What it does

This proxy sits between a client and an HTTPS server, establishing a TLS connection to the upstream server and then using kernel-level TLS splicing to efficiently transfer data without copying it through userspace.
It's designed to test the performance benefits of kTLS + splice() for high-throughput scenarios.

## How it works

1. **Listens on Unix domain sockets** (`/tmp/ktls-splice.sock` and `/tmp/ktls-copy.sock`)
2. **Accepts HTTP/1.1 requests** from clients via Unix domain sockets
3. **Establishes TLS connection** to the upstream server using Rustls
4. **Configures kTLS** to offload TLS operations to the kernel
5. **Uses `splice()`** to transfer response data directly from the kernel TLS socket to the client without copying through userspace
6. **Falls back to regular read/write** for the copy socket (for comparison)

## Requirements

- Linux kernel with kTLS support
- TLS kernel module loaded: `sudo modprobe tls`
- Check kTLS support: `grep TLS /boot/config-$(uname -r)`

## Usage

```bash
cargo run --release
```

Then connect to either socket:
- `/tmp/ktls-splice.sock` - Uses kTLS + splice() for data transfer
- `/tmp/ktls-copy.sock` - Uses regular read/write for comparison

Example client:
```bash
curl --unix-socket /tmp/ktls-splice.sock "http://ash-speed.hetzner.com/100MB.bin" -X GET --output /tmp/100MB.bin
```

## Experimental and Crude

This is intentionally experimental and crude. 
It's a proof-of-concept to explore kTLS performance characteristics, not production-ready code. 
Error handling is minimal, the HTTP parsing is basic, and it makes many assumptions about the protocol flow.

