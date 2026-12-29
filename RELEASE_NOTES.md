# Corvex v0.7.1 Release Notes

## macOS builds

Starting with v0.7.1, the macOS download is `corvex-0.7.1-darwin-arm64.tar.gz` for Apple Silicon. Intel Mac users can use the universal binary from v0.7.0.

## Subscription fixes

- Corvex now reads VLESS profiles that put the server address, port and user ID directly in `settings`. The nested `vnext` format remains supported.
- Parser warnings in `corvex.log` identify the line and column of malformed JSON or the profile and outbound that failed. Subscription tokens and proxy credentials stay out of these messages.

## Offline stop on macOS

- Run `corvex stop` to clear matching system proxies even if Xray has already exited or its PID file is gone. If you started with `--settings`, use the same file for cleanup.
- With a valid `proxy.port`, Corvex checks all local network services without looking up the default route. It disables only enabled SOCKS, HTTP and HTTPS proxies pointing to `127.0.0.1` on that port.
- The log shows timing for each stop phase. If macOS denies permission, you can retry the same command after Xray has exited.
