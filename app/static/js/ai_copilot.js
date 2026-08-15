/**
 * WiFi Auditor — Persistent Google Stitch AI Copilot Drawer Component
 */

function toggleAiCopilot() {
    const drawer = document.getElementById('aiCopilotDrawer');
    if (drawer) {
        drawer.classList.toggle('open');
        if (drawer.classList.contains('open')) {
            document.getElementById('aiInput')?.focus();
            loadAiHistory();
        }
    }
}

function formatAiMarkdown(text) {
    if (!text) return '';
    return text
        .replace(/```(powershell|bash|sh|json)?\n([\s\S]*?)```/g, '<pre><code>$2</code></pre>')
        .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
        .replace(/\*(.*?)\*/g, '<em>$1</em>')
        .replace(/`([^`]+)`/g, '<code>$1</code>')
        .replace(/\n/g, '<br>');
}

function loadAiHistory() {
    const messages = document.getElementById('aiMessages');
    if (!messages) return;

    fetch('/api/ai/copilot/history')
        .then(r => r.json())
        .then(data => {
            if (data.status === 'success' && data.history && data.history.length > 0) {
                messages.innerHTML = data.history.map(item => {
                    const cls = item.sender === 'user' ? 'ai-msg user' : 'ai-msg bot';
                    const content = item.sender === 'user' ? item.message : formatAiMarkdown(item.message);
                    return `<div class="${cls}">${content}</div>`;
                }).join('');
                messages.scrollTop = messages.scrollHeight;
            }
        })
        .catch(() => {});
}

function clearAiHistory() {
    if (!confirm('Clear all AI Copilot chat history?')) return;
    fetch('/api/ai/copilot/history', { method: 'DELETE' })
        .then(r => r.json())
        .then(() => {
            const messages = document.getElementById('aiMessages');
            if (messages) {
                messages.innerHTML = '<div class="ai-msg bot">👋 Chat history cleared. Ask me anything!</div>';
            }
        });
}

function sendAiPrompt(promptText) {
    const input = document.getElementById('aiInput');
    const messages = document.getElementById('aiMessages');
    const text = promptText || input?.value.trim();

    if (!text || !messages) return;

    if (input) input.value = '';

    const userDiv = document.createElement('div');
    userDiv.className = 'ai-msg user';
    userDiv.textContent = text;
    messages.appendChild(userDiv);
    messages.scrollTop = messages.scrollHeight;

    const botDiv = document.createElement('div');
    botDiv.className = 'ai-msg bot';
    botDiv.innerHTML = '<i class="fas fa-circle-notch fa-spin"></i> Analyzing security telemetry...';
    messages.appendChild(botDiv);
    messages.scrollTop = messages.scrollHeight;

    fetch('/api/ai/copilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prompt: text })
    })
    .then(r => r.json())
    .then(data => {
        if (data.status === 'success' && data.response) {
            botDiv.innerHTML = formatAiMarkdown(data.response);
        } else {
            botDiv.innerHTML = '<span style="color:var(--accent-red);"><i class="fas fa-exclamation-triangle"></i> Unable to process query. Please try again.</span>';
        }
        messages.scrollTop = messages.scrollHeight;
    })
    .catch(() => {
        botDiv.innerHTML = '<span style="color:var(--accent-red);"><i class="fas fa-exclamation-triangle"></i> Connection error to AI Copilot.</span>';
        messages.scrollTop = messages.scrollHeight;
    });
}

document.addEventListener('DOMContentLoaded', () => {
    const input = document.getElementById('aiInput');
    if (input) {
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                sendAiPrompt();
            }
        });
    }
});
