// Common dashboard utilities

// Format date/time
function formatTime(isoString) {
    if (!isoString) return 'N/A';
    const d = new Date(isoString);
    return d.toLocaleTimeString();
}

function formatDate(isoString) {
    if (!isoString) return 'N/A';
    const d = new Date(isoString);
    return d.toLocaleDateString() + ' ' + d.toLocaleTimeString();
}

// Format bytes
function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    let size = bytes;
    while (size >= 1024 && i < units.length - 1) {
        size /= 1024;
        i++;
    }
    return size.toFixed(1) + ' ' + units[i];
}

// Copy to clipboard
function copyToClipboard(text) {
    if (navigator.clipboard) {
        navigator.clipboard.writeText(text).catch(() => {});
    } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
    }
}

// Toast notification
function showToast(message, type = 'info', duration = 3000) {
    const container = document.getElementById('toastContainer') || (() => {
        const el = document.createElement('div');
        el.id = 'toastContainer';
        el.style.cssText = 'position:fixed;top:20px;right:20px;z-index:9999;display:flex;flex-direction:column;gap:8px;';
        document.body.appendChild(el);
        return el;
    })();
    const toast = document.createElement('div');
    const colors = {
        info: { bg: 'rgba(68,170,255,0.1)', border: 'rgba(68,170,255,0.3)', color: '#44aaff' },
        success: { bg: 'rgba(0,255,136,0.1)', border: 'rgba(0,255,136,0.3)', color: '#00ff88' },
        warning: { bg: 'rgba(255,170,0,0.1)', border: 'rgba(255,170,0,0.3)', color: '#ffaa00' },
        error: { bg: 'rgba(255,68,68,0.1)', border: 'rgba(255,68,68,0.3)', color: '#ff4444' }
    };
    const c = colors[type] || colors.info;
    toast.style.cssText = `
        background:${c.bg};border:1px solid ${c.border};color:${c.color};
        padding:12px 18px;border-radius:8px;font-size:13px;
        backdrop-filter:blur(10px);animation: slideIn 0.3s ease;
        max-width:400px;
    `;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, duration);
}

// Add CSS animation
const style = document.createElement('style');
style.textContent = `
    @keyframes slideIn {
        from { transform: translateX(100%); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
    }
`;
document.head.appendChild(style);

// Heartbeat to keep session alive
setInterval(() => {
    fetch('/api/system/info').catch(() => {});
}, 30000);

// Keyboard shortcuts
document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.shiftKey && e.key === 'S') {
        e.preventDefault();
        const btn = document.getElementById('startScanBtn');
        if (btn) btn.click();
    }
    if (e.key === 'Escape') {
        document.querySelectorAll('.modal.show').forEach(m => m.classList.remove('show'));
    }
});
