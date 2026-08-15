# WiFi Auditor — Agent Notes

## Run the app
```powershell
cd C:\Users\Donal\wifi-auditor
$env:AI_API_BASE = "http://127.0.0.1:11434/v1"
$env:AI_API_KEY = "ollama"
$env:AI_MODEL = "tinyllama"
.venv\Scripts\python.exe app\main.py
```
- Web UI: http://localhost:5000
- Credentials: admin / admin123
- Wi-Fi interface: `Wi-Fi`

## AI config (Ollama local)
- Base URL: `http://127.0.0.1:11434/v1`
- Model: `tinyllama`
- Key: any value (Ollama ignores it)
- Check loaded models: `curl.exe http://127.0.0.1:11434/api/tags`

## Key Windows compatibility
- **Scan**: `parse_netsh_wlan()` in `scanner.py` — uses `netsh wlan show networks mode=bssid`
- **Clients**: `_get_windows_arp_clients()` in `scanner.py` — uses `arp -a` + `netsh wlan show interfaces`
- **Geo**: IP via `api.ipify.org`, location via `ipinfo.io` / `ipapi.co`
- **Deauth**: ARP spoofing via scapy+Npcap in `main.py:_windows_disconnect_device()`

## Key changes made
- Added state_lock for thread-safe scan state
- WebSocket on async_mode=threading with error retry (max 5)
- Dashboard polling fallback at 3s if WS drops
- Toast notifications debounced at 3s
