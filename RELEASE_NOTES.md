# Corvex v0.8.0 Release Notes

## Faster startup

- Corvex now waits for Xray to listen on the local proxy port instead of pausing for a full second. On macOS, it checks that the new Xray process owns the listener before enabling the system proxy.
- JSON subscription checks start in panel order, 150 milliseconds apart, with up to three running at once. The first healthy response within the latency threshold wins. Corvex stops the other temporary processes and removes their configuration files.
- On macOS, Corvex enables SOCKS, HTTP and HTTPS with three system commands instead of six. When all three already match the local address and port without authentication, Corvex skips the writes and the authorization prompt.

## Complete Xray subscription profiles

- Corvex accepts a single JSON profile or an array of profiles. It preserves outbound dependencies, transport settings, DNS, balancers, observatory and fields introduced by newer Xray versions. The installed Xray must support the supplied options.
- Corvex applies local proxy, logging, DNS and routing settings to the downloaded profile. The tunnel check uses the resulting configuration with temporary ports and logging. On startup, the selected profile replaces the previous one.
- Corvex also checks an explicit fallback when a catch-all TCP rule uses a single balancer selecting the primary outbound. The HTTP probe passes the destination hostname through SOCKS5h.

Use a trusted subscription provider. Profiles can control Xray routing and reference local resources. Corvex keeps the SOCKS listener on loopback and filters subscription rules that send traffic directly by default. Enable `routes.merge-subs` only if you trust those rules.

## Diagnostics

- Corvex timestamps now use the computer's local time zone, with milliseconds and a numeric UTC offset.
- Tunnel failures include the HTTP client's error category. In debug mode, temporary Xray processes write raw output directly to the terminal. This output may contain private subscription data. Review it before sharing.
