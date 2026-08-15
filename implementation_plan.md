# Implementation Plan — Google Stitch UI Design Upgrade & Advanced Feature Expansion for WiFi Auditor

Enhance the WiFi Auditor web application using Google Stitch design principles (Google Labs AI-native UI design, modern glassmorphism dark aesthetic, micro-animations, neon telemetry indicators) and introduce high-value security auditing features.

## Proposed Upgrades & New Features ("Futures")

### 1. Google Stitch Design System & Aesthetic Upgrade
- **Modern AI-Native Glassmorphism Dark Theme**: Refine `style.css` with Google Stitch design tokens (acrylic transparency, subtle border glows, neon telemetry colors `#00ff88`, `#00f0ff`, `#a855f7`, `#ff3366`, `#ffb703`).
- **Command Palette (`Ctrl + K`) & Quick Actions**: Add a fast navigation and search overlay accessible anywhere in the web app.
- **Dynamic Telemetry & Active Glow Signals**: Live pulsing indicators for active scanning, WebSocket connection status, and real-time RSSI updates.

### 2. Built-in AI Security Assistant / Copilot Panel (Stitch AI Feature)
- **AI Security Drawer & Chat Interface**: A floating glassmorphic AI Copilot accessible on all pages.
- **Backend AI Integration**: Route query requests to the local Ollama AI model (configured at `http://127.0.0.1:11434/v1` as per `AGENTS.md`) with intelligent fallback rules for instant vulnerability explanations, risk remediation advice, and netsh command generation.

### 3. Rogue AP & Evil Twin Detection System
- **Heuristic Scanner**: Add automated backend checks in `scanner.py` / `main.py` for SSID cloning (same SSID with different BSSID or encryption downgrade), open networks matching known SSIDs, and abnormal signal spikes.
- **Visual Alert Banner**: Dedicated alert section on the Dashboard and Clients view highlighting suspicious Access Points.

### 4. Interactive Signal Heatmap with Custom Floorplan Canvas
- **Canvas-based Heatmap Renderer**: Replace basic dot rendering with an interactive HTML5 Canvas supporting background floorplan image upload, click-to-measure pins, smooth radial gradient heat dissipation, and exportable heatmap snapshots.

### 5. Visual Network Topology Graph Page (`/topology`)
- **Interactive Node Map**: New dedicated page displaying an interactive node layout of Access Points connected to Clients, color-coded by security tier and signal quality.

### 6. Automated Audit Scheduler & Report Exporter
- **Automated Periodic Scanning**: UI controls to toggle continuous or scheduled scans (e.g. every 1min, 5min, 15min).
- **Report Exporters**: Enhanced JSON / CSV / HTML export options in `reports.html`.

---

## User Review Required

> [!NOTE]
> All changes maintain full backward compatibility with Windows netsh and Scapy backends outlined in `AGENTS.md`. Ollama integration will gracefully fallback to deterministic AI rules if the Ollama service is offline.

---

## Proposed Changes

### Backend Logic & API Routes

#### [MODIFY] [app/main.py](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/main.py)
- Add `/api/ai/copilot` endpoint for real-time security advice and network diagnostics via Ollama or local rule model.
- Add `/api/scan/rogue_check` and include rogue AP detection flags in `/api/scan/results`.
- Add `/api/scheduler/config` for auto-scan interval handling.
- Register `/topology` page route.

#### [MODIFY] [app/scanner.py](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/scanner.py)
- Add Evil Twin / Rogue AP detection algorithm (`detect_rogue_access_points`).
- Enhance risk tier calculations and client probe logging.

---

### Styling & Design System (Google Stitch Aesthetics)

#### [MODIFY] [app/static/css/style.css](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/static/css/style.css)
- Implement Stitch Design Tokens (CSS Variables for glass acrylics, neon accents, ambient glows, gradients).
- Add styles for AI Assistant drawer, Command Palette modal, Network Topology graph, active status chips, and refined table animations.

---

### Templates & User Interface

#### [MODIFY] [app/templates/base.html](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/templates/base.html)
- Add floating AI Copilot toggle button, AI assistant drawer template, Command Palette shortcut modal, and link to Topology page.

#### [MODIFY] [app/templates/dashboard.html](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/templates/dashboard.html)
- Enhance charts with gradient fills, add Rogue AP warning banner, dynamic live telemetry header, and quick-filter chips.

#### [NEW] [app/templates/topology.html](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/templates/topology.html)
- Create interactive HTML5 Canvas topology visualization of APs and connected clients.

#### [MODIFY] [app/templates/heatmap.html](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/templates/heatmap.html)
- Upgrade to interactive canvas heatmap with custom floorplan upload and gradient heat map rendering.

#### [MODIFY] [app/templates/clients.html](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/templates/clients.html)
- Add client vendor badges, RSSI quality meter, and rogue client detection indicators.

#### [MODIFY] [app/templates/reports.html](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/templates/reports.html)
- Enhance reporting layout with executive summaries, PDF print preview stylesheet, and CSV export.

---

### Frontend Scripts

#### [NEW] [app/static/js/ai_copilot.js](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/static/js/ai_copilot.js)
- Handle AI drawer interactions, quick prompts ("Explain vulnerabilities", "How to fix WEP", "Generate netsh command"), streaming response state, and auto-diagnostics.

#### [NEW] [app/static/js/cmd_palette.js](file:///c:/Users/Donal/Desktop/Luray@202211082/Teddy-202211082/app/static/js/cmd_palette.js)
- Global keyboard listener (`Ctrl + K` or `Cmd + K`) for instant actions and page navigation.

---

## Verification Plan

### Automated & Unit Tests
- Execute Python syntax and model verification:
  ```powershell
  python -m unittest discover -s tests
  ```

### Manual Verification
- Test Flask server startup:
  ```powershell
  .venv\Scripts\python.exe app\main.py
  ```
- Verify UI visually in browser:
  - Check Google Stitch neon glassmorphic theme, responsive sidebar, and navigation links.
  - Test AI Copilot panel (`/api/ai/copilot`).
  - Test Command Palette (`Ctrl + K`).
  - Test Topology map (`/topology`).
  - Test floorplan canvas heatmap (`/heatmap`).
