// PHI Scanner Web UI JavaScript

// Utility functions
function formatNumber(num) {
    return num.toLocaleString();
}

function formatDate(dateStr) {
    if (!dateStr) return '';
    const date = new Date(dateStr);
    return date.toLocaleString();
}

function formatPercentage(value) {
    return `${value.toFixed(1)}%`;
}

// Risk tier colors
const RISK_COLORS = {
    'High': 'risk-high',
    'Medium': 'risk-medium',
    'Low': 'risk-low',
    'None': 'risk-none'
};

// Status colors
const STATUS_COLORS = {
    'pending': 'bg-gray-100 text-gray-800',
    'running': 'bg-blue-100 text-blue-800',
    'completed': 'bg-green-100 text-green-800',
    'failed': 'bg-red-100 text-red-800',
    'cancelled': 'bg-yellow-100 text-yellow-800'
};

// API helper
async function apiCall(endpoint, options = {}) {
    const response = await fetch(`/api${endpoint}`, {
        headers: {
            'Content-Type': 'application/json',
            ...options.headers
        },
        ...options
    });

    if (!response.ok) {
        const error = await response.json();
        throw new Error(error.detail || 'API request failed');
    }

    return response.json();
}

// Toast notifications
function showToast(message, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `fixed bottom-4 right-4 px-6 py-3 rounded-lg shadow-lg text-white z-50 ${
        type === 'success' ? 'bg-green-600' :
        type === 'error' ? 'bg-red-600' :
        'bg-blue-600'
    }`;
    toast.textContent = message;
    document.body.appendChild(toast);

    setTimeout(() => {
        toast.classList.add('opacity-0', 'transition-opacity');
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

// Export to window for global access
window.apiCall = apiCall;
window.showToast = showToast;
window.formatNumber = formatNumber;
window.formatDate = formatDate;
window.formatPercentage = formatPercentage;
window.RISK_COLORS = RISK_COLORS;
window.STATUS_COLORS = STATUS_COLORS;
