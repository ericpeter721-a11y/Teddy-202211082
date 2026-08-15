/**
 * WiFi Auditor — Command Palette (Ctrl + K) Component
 */

const COMMANDS = [
    { title: 'Dashboard', icon: 'fa-tachometer-alt', action: () => window.location.href = '/dashboard' },
    { title: 'Connected Clients', icon: 'fa-users', action: () => window.location.href = '/clients' },
    { title: 'Tracked Devices', icon: 'fa-network-wired', action: () => window.location.href = '/devices' },
    { title: 'Network Topology Map', icon: 'fa-project-diagram', action: () => window.location.href = '/topology' },
    { title: 'Signal Telemetry Analytics', icon: 'fa-chart-line', action: () => window.location.href = '/analytics' },
    { title: 'Vulnerability Knowledgebase', icon: 'fa-shield-virus', action: () => window.location.href = '/vulnerabilities' },
    { title: 'Signal Heatmap', icon: 'fa-map-marked-alt', action: () => window.location.href = '/heatmap' },
    { title: 'Packet Capture', icon: 'fa-camera', action: () => window.location.href = '/capture' },
    { title: 'Audit Reports', icon: 'fa-file-alt', action: () => window.location.href = '/reports' },
    { title: 'Resident Portal', icon: 'fa-user-shield', action: () => window.location.href = '/resident' },
    { title: 'Settings', icon: 'fa-cog', action: () => window.location.href = '/settings' },
    { title: 'Start Wi-Fi Scan', icon: 'fa-play', action: () => { if (typeof startScan === 'function') startScan(); toggleCmdPalette(); } },
    { title: 'Stop Wi-Fi Scan', icon: 'fa-stop', action: () => { if (typeof stopScan === 'function') stopScan(); toggleCmdPalette(); } },
    { title: 'Ask AI Copilot', icon: 'fa-robot', action: () => { toggleCmdPalette(); toggleAiCopilot(); } }
];


function toggleCmdPalette() {
    const backdrop = document.getElementById('cmdPaletteBackdrop');
    if (!backdrop) return;
    backdrop.classList.toggle('open');
    if (backdrop.classList.contains('open')) {
        const input = document.getElementById('cmdInput');
        if (input) {
            input.value = '';
            input.focus();
            renderCmdResults(COMMANDS);
        }
    }
}

function renderCmdResults(items) {
    const results = document.getElementById('cmdResults');
    if (!results) return;

    if (items.length === 0) {
        results.innerHTML = '<div class="cmd-item text-muted">No matching commands found.</div>';
        return;
    }

    results.innerHTML = items.map((item, idx) => `
        <div class="cmd-item ${idx === 0 ? 'selected' : ''}" onclick="executeCmd(${COMMANDS.indexOf(item)})">
            <i class="fas ${item.icon}"></i>
            <span>${item.title}</span>
        </div>
    `).join('');
}

function executeCmd(index) {
    if (COMMANDS[index] && COMMANDS[index].action) {
        COMMANDS[index].action();
    }
}

document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        toggleCmdPalette();
    }
    if (e.key === 'Escape') {
        const backdrop = document.getElementById('cmdPaletteBackdrop');
        if (backdrop && backdrop.classList.contains('open')) {
            backdrop.classList.remove('open');
        }
        const drawer = document.getElementById('aiCopilotDrawer');
        if (drawer && drawer.classList.contains('open')) {
            drawer.classList.remove('open');
        }
    }
});

document.addEventListener('DOMContentLoaded', () => {
    const input = document.getElementById('cmdInput');
    if (input) {
        input.addEventListener('input', (e) => {
            const query = e.target.value.toLowerCase();
            const filtered = COMMANDS.filter(c => c.title.toLowerCase().includes(query));
            renderCmdResults(filtered);
        });
    }
});
