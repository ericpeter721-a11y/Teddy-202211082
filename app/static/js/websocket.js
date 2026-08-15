// WebSocket client for real-time updates

class WiFiWebSocket {
    constructor() {
        this.socket = null;
        this.connected = false;
        this.listeners = {};
        this.reconnectAttempts = 0;
        this.maxReconnectAttempts = 10;
    }

    connect() {
        if (this.socket && this.socket.readyState === WebSocket.OPEN) return;

        try {
            this.socket = io({
                transports: ['websocket', 'polling'],
                reconnection: true,
                reconnectionAttempts: this.maxReconnectAttempts,
                reconnectionDelay: 2000,
                timeout: 10000
            });

            this.socket.on('connect', () => {
                console.log('[WS] Connected:', this.socket.id);
                this.connected = true;
                this.reconnectAttempts = 0;
                this._trigger('connect', { sid: this.socket.id });
            });

            this.socket.on('disconnect', (reason) => {
                console.log('[WS] Disconnected:', reason);
                this.connected = false;
                this._trigger('disconnect', { reason });
            });

            this.socket.on('connect_error', (error) => {
                console.error('[WS] Connection error:', error);
                this.reconnectAttempts++;
                this._trigger('error', { error });
            });

            this.socket.on('reconnect', (attempt) => {
                console.log('[WS] Reconnected after', attempt, 'attempts');
                this.connected = true;
                this._trigger('reconnect', { attempt });
            });

            this.socket.on('scan_update', (data) => {
                this._trigger('scan_update', data);
            });

            this.socket.on('handshake_progress', (data) => {
                this._trigger('handshake_progress', data);
            });

            this.socket.on('crack_progress', (data) => {
                this._trigger('crack_progress', data);
            });

            this.socket.on('security_alert', (data) => {
                this._trigger('security_alert', data);
            });

            this.socket.on('auth_status', (data) => {
                this._trigger('auth_status', data);
            });

        } catch (e) {
            console.error('[WS] Init error:', e);
        }
    }

    disconnect() {
        if (this.socket) {
            this.socket.disconnect();
            this.socket = null;
        }
        this.connected = false;
    }

    emit(event, data) {
        if (this.socket && this.connected) {
            this.socket.emit(event, data);
        }
    }

    on(event, callback) {
        if (!this.listeners[event]) {
            this.listeners[event] = [];
        }
        if (!this.listeners[event].includes(callback)) {
            this.listeners[event].push(callback);
        }
    }

    off(event, callback) {
        if (this.listeners[event]) {
            this.listeners[event] = this.listeners[event].filter(cb => cb !== callback);
        }
    }

    _trigger(event, data) {
        if (this.listeners[event]) {
            this.listeners[event].forEach(cb => {
                try { cb(data); } catch (e) { console.error('[WS] Listener error:', e); }
            });
        }
    }

    joinScan(scanId) {
        this.emit('join_scan', { scan_id: scanId });
    }

    leaveScan(scanId) {
        this.emit('leave_scan', { scan_id: scanId });
    }
}

// Initialize global WebSocket client
const wsClient = new WiFiWebSocket();

// Auto-connect on page load
document.addEventListener('DOMContentLoaded', () => {
    setTimeout(() => wsClient.connect(), 1500);
});
