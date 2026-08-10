// COMPLETELY DISABLE & SUPPRESS ALL BROWSER NATIVE ALERT POPUPS (127.0.0.1:5000 says ...)
window.alert = function(msg) {
    console.log('[SUPPRESSED_ALERT]:', msg);
    if (typeof msg === 'string' && msg.length > 0 && msg !== '1' && msg !== 'true') {
        showCyberToast(msg, 'info');
    }
};

let typeChartInstance = null;
let ipChartInstance = null;
let currentThreats = [];

function escapeHtml(str) {
    if (typeof str !== 'string') str = String(str);
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}


function showCyberToast(msg, type = 'success') {
    if (typeof msg !== 'string' || !msg || msg === '1' || msg === 'true') {
        msg = type === 'error' ? 'Action failed' : 'Operation completed successfully!';
    }
    let toastContainer = document.getElementById('cyberToastContainer');
    if (!toastContainer) {
        toastContainer = document.createElement('div');
        toastContainer.id = 'cyberToastContainer';
        toastContainer.style.cssText = 'position:fixed; bottom:20px; right:20px; z-index:10000; display:flex; flex-direction:column; gap:10px; font-family:"Fira Code", monospace;';
        document.body.appendChild(toastContainer);
    }

    const toast = document.createElement('div');
    toast.style.cssText = `background:#0f172a; border:1px solid ${type === 'error' ? '#ff0055' : '#00ff66'}; color:${type === 'error' ? '#ff0055' : '#00ff66'}; padding:12px 18px; border-radius:8px; box-shadow:0 0 20px rgba(0,0,0,0.8); font-size:12px; display:flex; align-items:center; gap:8px; z-index:10000;`;
    toast.innerHTML = `<i class="fa-solid ${type === 'error' ? 'fa-triangle-exclamation' : 'fa-circle-check'}"></i> ${escapeHtml(msg)}`;

    toastContainer.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.5s ease';
        setTimeout(() => toast.remove(), 500);
    }, 3000);
}


document.addEventListener('DOMContentLoaded', () => {
    initMatrixRain();
    initSidebarTabs();
    initCharts();
    setupSIEMEvents();
    setupMetaEvents();
    setupReconEvents();
    setupCryptoEvents();
    setupBreachEvents();

    // Auto-Run Threat Engine immediately on page load
    loadDemoLogs();
    loadUserCyberNews();

    // Continuous Live SOC Threat Stream every 4 seconds
    setInterval(loadDemoLogs, 4000);
});



// 1. Sidebar Tab Switching
function switchTab(tabId, el) {
    if (!tabId) return;
    const navItems = document.querySelectorAll('.nav-item');
    const tabPanes = document.querySelectorAll('.tab-pane');

    navItems.forEach(nav => nav.classList.remove('active'));
    tabPanes.forEach(pane => {
        pane.classList.remove('active');
        pane.style.display = 'none';
    });

    if (el) {
        el.classList.add('active');
    } else {
        const btn = document.querySelector(`.nav-item[data-tab="${tabId}"]`);
        if (btn) btn.classList.add('active');
    }

    const targetPane = document.getElementById(tabId);
    if (targetPane) {
        targetPane.classList.add('active');
        targetPane.style.display = 'block';
    }

    if (tabId.startsWith('tab-admin')) {
        loadAdminData();
    }
    if (tabId === 'tab-news') {
        loadUserCyberNews();
    }
}

function initSidebarTabs() {
    const navItems = document.querySelectorAll('.nav-item');
    navItems.forEach(item => {
        item.addEventListener('click', (e) => {
            if (item.tagName === 'A') return;
            e.preventDefault();
            const targetTab = item.getAttribute('data-tab');
            if (targetTab) switchTab(targetTab, item);
        });
    });
}




// 2. Charts Initialization
function initCharts() {
    const canvasType = document.getElementById('typeChart');
    const canvasIP = document.getElementById('ipChart');
    if (!canvasType || !canvasIP) return;

    const ctxType = canvasType.getContext('2d');
    typeChartInstance = new Chart(ctxType, {
        type: 'doughnut',
        data: { labels: ['No Data'], datasets: [{ data: [1], backgroundColor: ['#1e293b'], borderColor: '#070a12' }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: '#94a3b8', font: { family: 'Fira Code' } } } } }
    });

    const ctxIP = canvasIP.getContext('2d');

    ipChartInstance = new Chart(ctxIP, {
        type: 'bar',
        data: { labels: ['None'], datasets: [{ label: 'Attacks', data: [0], backgroundColor: '#00f3ff' }] },
        options: {
            responsive: true, maintainAspectRatio: false,
            scales: { x: { ticks: { color: '#94a3b8' } }, y: { ticks: { color: '#94a3b8' } } },
            plugins: { legend: { display: false } }
        }
    });
}

// 3. TAB 1: Log SIEM Events
function setupSIEMEvents() {
    const dropzone = document.getElementById('dropzone');
    const fileInput = document.getElementById('logFileInput');
    if (dropzone && fileInput) {
        dropzone.addEventListener('click', () => fileInput.click());
        fileInput.addEventListener('change', (e) => { if (e.target.files.length) uploadSIEMLog(e.target.files[0]); });
    }

    const searchInput = document.getElementById('searchInput');
    const severityFilter = document.getElementById('severityFilter');
    const closeModalBtn = document.getElementById('closeModalBtn');
    if (searchInput) searchInput.addEventListener('input', filterSIEMTable);
    if (severityFilter) severityFilter.addEventListener('change', filterSIEMTable);
    if (closeModalBtn) closeModalBtn.addEventListener('click', () => document.getElementById('detailModal')?.classList.add('hidden'));
}



async function loadDemoLogs() {
    if (!document.getElementById('statTotalLogs')) return;
    try {
        const res = await fetch('/api/siem/demo');
        const data = await res.json();
        if (data.success) updateSIEMDashboard(data);
    } catch (e) {}
}


async function uploadSIEMLog(file) {
    const fd = new FormData();
    fd.append('log_file', file);
    const res = await fetch('/api/siem/upload', { method: 'POST', body: fd });
    const data = await res.json();
    if (data.success) updateSIEMDashboard(data);
}

function logToCyberConsole(msg, type = 'info') {
    const consoleBox = document.getElementById('cyberConsole');
    if (!consoleBox) return;

    const timeStr = new Date().toLocaleTimeString();
    const div = document.createElement('div');

    let colorClass = 'text-cyan';
    if (type === 'critical') colorClass = 'text-red';
    if (type === 'high') colorClass = 'text-magenta';
    if (type === 'warn') colorClass = 'yellow-txt';
    if (type === 'success') colorClass = 'green-txt';

    div.className = `console-line ${colorClass}`;
    div.innerHTML = `[${timeStr}] ${msg}`;

    consoleBox.appendChild(div);

    while (consoleBox.children.length > 50) {
        consoleBox.removeChild(consoleBox.firstChild);
    }
    consoleBox.scrollTop = consoleBox.scrollHeight;
}

function updateSIEMDashboard(data) {
    currentThreats = data.threats || [];
    const statTotal = document.getElementById('statTotalLogs');
    const statThreats = document.getElementById('statThreats');
    const statCritical = document.getElementById('statCritical');
    const statIPs = document.getElementById('statIPs');

    if (!statTotal || !statThreats || !statCritical || !statIPs) return;

    statTotal.textContent = data.total_logs_analyzed || 0;
    statThreats.textContent = currentThreats.length;
    statCritical.textContent = currentThreats.filter(t => t.severity === 'CRITICAL').length;
    statIPs.textContent = new Set(currentThreats.map(t => t.ip)).size;


    // Stream live entries to hacker console
    if (currentThreats.length) {
        const randomThreat = currentThreats[Math.floor(Math.random() * currentThreats.length)];
        const geoInfo = randomThreat.geo ? ` (${randomThreat.geo.country})` : '';
        const level = randomThreat.severity === 'CRITICAL' ? 'critical' : 'warn';
        logToCyberConsole(`[ALERT_${randomThreat.severity}] Ingress IP ${randomThreat.ip}${geoInfo} -> ${randomThreat.type}: ${randomThreat.path}`, level);
    } else {
        logToCyberConsole(`[SENSOR_OK] Packet inspection scan complete. System normal.`, 'success');
    }

    updateSIEMCharts(currentThreats);
    renderSIEMTable(currentThreats);
}


function updateSIEMCharts(threats) {
    if (!typeChartInstance || !ipChartInstance) return;
    if (!threats.length) return;

    const typeCounts = {};
    threats.forEach(t => typeCounts[t.type] = (typeCounts[t.type] || 0) + 1);

    typeChartInstance.data.labels = Object.keys(typeCounts);
    typeChartInstance.data.datasets[0].data = Object.values(typeCounts);
    typeChartInstance.data.datasets[0].backgroundColor = ['#ff0055', '#ff007f', '#ffcc00', '#00f3ff', '#9d00ff'];
    typeChartInstance.update();

    const ipCounts = {};
    threats.forEach(t => ipCounts[t.ip] = (ipCounts[t.ip] || 0) + 1);
    const sorted = Object.entries(ipCounts).sort((a,b) => b[1]-a[1]).slice(0, 5);

    ipChartInstance.data.labels = sorted.map(i => i[0]);
    ipChartInstance.data.datasets[0].data = sorted.map(i => i[1]);
    ipChartInstance.update();
}

function renderSIEMTable(threats) {
    const tbody = document.getElementById('threatTableBody');
    tbody.innerHTML = '';
    if (!threats.length) {
        tbody.innerHTML = `<tr class="empty-row"><td colspan="6">No security threats detected.</td></tr>`;
        return;
    }
    threats.forEach((t, i) => {
        const tr = document.createElement('tr');
        const geoStr = t.geo ? ` (${escapeHtml(t.geo.country)}, ${escapeHtml(t.geo.city)})` : '';
        tr.innerHTML = `
            <td><span class="badge-v" style="background:${t.severity === 'CRITICAL' ? '#ff0055' : '#ffcc00'}">${escapeHtml(t.severity)}</span></td>
            <td class="cyan-txt"><strong>${escapeHtml(t.type)}</strong></td>
            <td class="yellow-txt">${escapeHtml(t.ip)}<br><small style="color:#94a3b8; font-size:10px;">${geoStr}</small></td>
            <td><code>${escapeHtml(t.method)}</code></td>
            <td style="max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;"><code>${escapeHtml(t.path)}</code></td>
            <td><button class="cyber-btn btn-export" onclick="inspectThreat(${i})">INSPECT</button></td>
        `;
        tbody.appendChild(tr);
    });
}


function filterSIEMTable() {
    const searchVal = document.getElementById('searchInput').value.toLowerCase();
    const severityVal = document.getElementById('severityFilter').value;
    const filtered = currentThreats.filter(t => {
        const matchesSearch = t.ip.toLowerCase().includes(searchVal) || t.type.toLowerCase().includes(searchVal) || t.path.toLowerCase().includes(searchVal);
        const matchesSeverity = (severityVal === 'ALL') || (t.severity === severityVal);
        return matchesSearch && matchesSeverity;
    });
    renderSIEMTable(filtered);
}

function inspectThreat(i) {

    const t = currentThreats[i];
    if (!t) return;
    document.getElementById('mType').textContent = t.type;
    document.getElementById('mSeverity').textContent = t.severity;
    const geoInfo = t.geo ? ` [Country: ${t.geo.country} | City: ${t.geo.city} | ISP: ${t.geo.isp}]` : '';
    document.getElementById('mIP').textContent = t.ip + geoInfo;
    document.getElementById('mPayload').textContent = `${t.method} ${t.path}`;
    document.getElementById('mPattern').textContent = t.matched_pattern;
    document.getElementById('detailModal').classList.remove('hidden');
}


// 4. TAB 2: MetaExtract Events
function setupMetaEvents() {
    const drop = document.getElementById('metaDropzone');
    const input = document.getElementById('metaFileInput');
    const webBtn = document.getElementById('webMetaBtn');

    if (drop && input) {
        drop.addEventListener('click', () => input.click());
        input.addEventListener('change', (e) => { if (e.target.files.length) uploadMetaFile(e.target.files[0]); });

        drop.addEventListener('dragover', (e) => {
            e.preventDefault();
            drop.classList.add('dragover');
        });

        drop.addEventListener('dragleave', () => drop.classList.remove('dragover'));

        drop.addEventListener('drop', (e) => {
            e.preventDefault();
            drop.classList.remove('dragover');
            if (e.dataTransfer.files.length) {
                uploadMetaFile(e.dataTransfer.files[0]);
            }
        });
    }

    if (webBtn) {
        webBtn.addEventListener('click', async () => {
            const url = document.getElementById('webUrlInput').value.trim();
            if (!url) return showCyberToast('Enter a target URL.');
            try {
                const res = await fetch('/api/metadata/web', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ url: url })
                });
                const data = await res.json();
                showMetaOutput(data);
            } catch (err) {
                showCyberToast('Web header scan failed: ' + err);
            }
        });
    }
}

async function uploadMetaFile(file) {
    const drop = document.getElementById('metaDropzone');
    const origHtml = drop.innerHTML;
    drop.innerHTML = `<i class="fa-solid fa-spinner fa-spin upload-icon cyan-txt"></i><p class="upload-title">ANALYZING FILE METADATA...</p>`;

    const fd = new FormData();
    fd.append('file', file);
    try {
        const res = await fetch('/api/metadata/analyze', { method: 'POST', body: fd });
        const data = await res.json();
        showMetaOutput(data);
    } catch (err) {
        showCyberToast('Error analyzing file metadata: ' + err);
    } finally {
        drop.innerHTML = origHtml;
    }
}


function showMetaOutput(data) {
    const box = document.getElementById('metaResultBox');
    const out = document.getElementById('metaOutput');

    let htmlOverlay = '';
    if (data.type === 'image' && data.latitude && data.longitude) {
        htmlOverlay = `
<div style="background: rgba(0, 243, 255, 0.1); border: 1px solid #00f3ff; border-radius: 8px; padding: 16px; margin-bottom: 16px;">
    <h3 style="color: #00f3ff; font-family: Orbitron; margin-bottom: 8px;"><i class="fa-solid fa-location-dot"></i> GEOLOCATION DATA EXTRACTED</h3>
    <p><strong>Latitude:</strong> <span style="color: #00ff66; font-size: 16px;">${data.latitude}</span></p>
    <p><strong>Longitude:</strong> <span style="color: #00ff66; font-size: 16px;">${data.longitude}</span></p>
    <p style="margin-top: 8px;"><a href="${data.google_maps_url}" target="_blank" class="cyber-btn btn-demo" style="text-decoration: none; padding: 6px 12px; font-size: 11px;"><i class="fa-solid fa-map-location-dot"></i> OPEN IN GOOGLE MAPS</a></p>
</div>`;
    }

    out.innerHTML = htmlOverlay + `<pre style="margin:0;">` + escapeHtml(JSON.stringify(data, null, 2)) + `</pre>`;
    box.classList.remove('hidden');
}


// 5. TAB 3: Recon Events
function setupReconEvents() {
    const btn = document.getElementById('reconScanBtn');
    if (!btn) return;

    btn.addEventListener('click', async () => {
        const target = document.getElementById('reconTargetInput').value.trim();
        if (!target) return showCyberToast('Enter a target IP or Domain.');

        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> RUNNING SCAN...`;
        try {
            const res = await fetch('/api/recon/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: target })
            });
            const data = await res.json();
            document.getElementById('reconOutput').textContent = JSON.stringify(data, null, 2);
            document.getElementById('reconResultBox').classList.remove('hidden');
        } catch (err) {
            showCyberToast('Recon failed: ' + err);
        } finally {
            btn.innerHTML = `<i class="fa-solid fa-radar"></i> START RECON SCAN`;
        }
    });
}

// 6. TAB 4: CryptoLab Events
function setupCryptoEvents() {
    const hashBtn = document.getElementById('identifyHashBtn');
    const passBtn = document.getElementById('testPassBtn');

    if (hashBtn) {
        hashBtn.addEventListener('click', async () => {
            const hash = document.getElementById('hashInput').value.trim();
            if (!hash) return;
            const res = await fetch('/api/crypto/hash', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ hash: hash })
            });
            const data = await res.json();
            document.getElementById('hashResult').innerHTML = `
                <strong>Length:</strong> ${data.length} chars | <strong>Identified Hash Type:</strong> <span class="yellow-txt">${data.identified_types ? data.identified_types.join(', ') : 'Unknown'}</span>
            `;
        });
    }

    if (passBtn) {
        passBtn.addEventListener('click', async () => {
            const pass = document.getElementById('passInput').value;
            if (!pass) return;
            const res = await fetch('/api/crypto/entropy', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password: pass })
            });
            const data = await res.json();
            document.getElementById('passResult').innerHTML = `
                <strong>Length:</strong> ${data.length} | <strong>Entropy:</strong> <span class="cyan-txt">${data.entropy_bits} bits</span> | <strong>Strength Rating:</strong> <span class="text-red">${data.strength_rating}</span>
            `;
        });
    }
}

// 7. TAB 6: Data Breach Events
function saveHibpKey() {
    const keyInput = document.getElementById('hibpApiKeyInput');
    const key = keyInput.value.trim();
    const status = document.getElementById('hibpKeyStatus');

    if (!key) {
        status.innerHTML = `<span style="color:#ff0055;">⚠️ Please enter a valid HIBP API Key.</span>`;
        return;
    }

    localStorage.setItem('hibp_api_key', key);
    status.innerHTML = `<span style="color:#00ff66;">✅ HIBP API Key Saved & Activated!</span>`;
    keyInput.value = '';
}

function setupBreachEvents() {
    const passBtn = document.getElementById('checkPwnedPassBtn');
    const emailBtn = document.getElementById('checkEmailBreachBtn');

    if (passBtn) {
        passBtn.addEventListener('click', async () => {
            const pass = document.getElementById('pwnedPassInput').value;
            if (!pass) return showCyberToast('Enter a password to check.');
            passBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> CHECKING...`;
            try {
                const res = await fetch('/api/breach/pwned_pass', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password: pass })
                });
                const data = await res.json();
                const out = document.getElementById('pwnedPassResult');
                if (out) {
                    out.classList.remove('hidden');
                    out.innerHTML = `<div style="padding:12px; border-radius:6px; background:${data.pwned ? 'rgba(255,0,85,0.2)' : 'rgba(0,255,102,0.2)'}; border:1px solid ${data.pwned ? '#ff0055' : '#00ff66'};">
                        <strong>Status:</strong> ${data.status}<br>
                        <strong>Times Leaked:</strong> <span class="yellow-txt">${data.count || 0} times</span>
                    </div>`;
                }
            } catch (err) {
                showCyberToast('Error checking Pwned password: ' + err);
            } finally {
                passBtn.innerHTML = `<i class="fa-solid fa-shield-virus"></i> CHECK PWNED DATABASE`;
            }
        });
    }

    if (emailBtn) {
        emailBtn.addEventListener('click', async () => {
            const email = document.getElementById('breachEmailInput').value.trim();
            if (!email) return showCyberToast('Enter an email address.');
            const savedHibpKey = localStorage.getItem('hibp_api_key') || '';

            emailBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> CHECKING...`;
            try {
                const res = await fetch('/api/breach/email', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email: email, api_key: savedHibpKey })
                });
                const data = await res.json();
                const outBox = document.getElementById('emailBreachResult');
                if (outBox) outBox.innerHTML = `<pre class="code-box">${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
            } catch (err) {
                showCyberToast('Error checking email breaches: ' + err);
            } finally {
                emailBtn.innerHTML = `<i class="fa-solid fa-envelope"></i> CHECK EMAIL BREACHES`;
            }
        });
    }
}

    document.getElementById('scanDlpBtn')?.addEventListener('click', async () => {

        const text = document.getElementById('dlpInputText').value.trim();
        if (!text) return showCyberToast('Paste text or code to scan.');
        const btn = document.getElementById('scanDlpBtn');
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> SCANNING...`;
        try {
            const res = await fetch('/api/breach/dlp', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ content: text })
            });
            const data = await res.json();
            let html = `<p style="margin-bottom:8px; font-weight:bold;">Total Secrets Found: <span style="color:${data.total_secrets_found ? '#ff0055' : '#00ff66'};">${data.total_secrets_found}</span></p>`;
            if (data.findings && data.findings.length) {
                html += `<div class="table-responsive"><table class="cyber-table"><thead><tr><th>LINE</th><th>SECRET TYPE</th><th>SEVERITY</th><th>MATCHED PATTERN</th></tr></thead><tbody>`;
                data.findings.forEach(f => {
                    html += `<tr><td>${f.line_number}</td><td class="yellow-txt">${f.secret_type}</td><td><span class="badge-v" style="background:#ff0055">${f.severity}</span></td><td><code>${escapeHtml(f.matched_sample)}</code></td></tr>`;
                });
                html += `</tbody></table></div>`;
            } else {
                html += `<p style="color:#00ff66;">✅ No leaked API keys, credit cards, or private secrets found in the scanned content.</p>`;
            }
            document.getElementById('dlpResultBox').innerHTML = html;
        } catch (err) {
            showCyberToast('DLP Scan error: ' + err);
        } finally {
            btn.innerHTML = `<i class="fa-solid fa-searchengin"></i> SCAN FOR LEAKED SECRETS`;
        }
    });

async function changeAdminPassword() {

    const input = document.getElementById('newAdminPasswordInput');
    const status = document.getElementById('passChangeStatus');
    const newPass = input.value.trim();
    if (!newPass) {
        status.innerHTML = `<span style="color:#ff0055;">⚠️ Please enter a valid new password.</span>`;
        return;
    }

    try {
        const res = await fetch('/api/user/change_password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password: newPass })
        });
        const data = await res.json();
        if (data.success) {
            status.innerHTML = `<span style="color:#00ff66;">✅ Password Updated Successfully!</span>`;
            input.value = '';
        } else {
            status.innerHTML = `<span style="color:#ff0055;">⚠️ ${escapeHtml(data.error)}</span>`;
        }
    } catch (err) {
        status.innerHTML = `<span style="color:#ff0055;">⚠️ Error updating password: ${err}</span>`;
    }
}

async function adminDeleteUser(userId) {
    if (!confirm(`Are you sure you want to delete User #${userId}?`)) return;
    try {
        const res = await fetch('/api/admin/user/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: userId })
        });
        const data = await res.json();
        if (data.success) {
            showCyberToast(data.message);
            loadAdminData();
        } else {
            showCyberToast(data.error);
        }
    } catch (err) {
        showCyberToast('Delete user error: ' + err);
    }
}

async function adminChangeRole(userId, newRole) {
    try {
        const res = await fetch('/api/admin/user/role', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: userId, role: newRole })
        });
        const data = await res.json();
        if (data.success) {
            loadAdminData();
        } else {
            showCyberToast(data.error);
        }
    } catch (err) {
        showCyberToast('Change role error: ' + err);
    }
}

async function adminToggleUserStatus(userId, is_active) {
    try {
        const res = await fetch('/api/admin/user/toggle_status', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: userId, is_active: is_active })
        });
        const data = await res.json();
        if (data.success) {
            loadAdminData();
        } else {
            showCyberToast(data.error);
        }
    } catch (err) {
        showCyberToast('Toggle user status error: ' + err);
    }
}


async function adminCreateAnnouncement() {

    const content = document.getElementById('annContentInput')?.value || '';
    const category = document.getElementById('annCategorySelect')?.value || 'General';

    if (!title || !content) {
        showCyberToast('Please enter both Title and Content!');
        return;
    }

    try {
        const res = await fetch('/api/admin/announcement/create', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ title, content, category })
        });
        const data = await res.json();
        if (data.success) {
            showCyberToast(data.message);
            document.getElementById('annTitleInput').value = '';
            document.getElementById('annContentInput').value = '';
            loadAdminData();
        } else {
            showCyberToast(data.error);
        }
    } catch (err) {
        showCyberToast('Error creating announcement: ' + err);
    }
}

async function adminToggleAnnouncement(id, is_published) {
    try {
        const res = await fetch('/api/admin/announcement/toggle', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id, is_published })
        });
        const data = await res.json();
        if (data.success) {
            loadAdminData();
        } else {
            showCyberToast(data.error);
        }
    } catch (err) {
        showCyberToast('Error toggling announcement: ' + err);
    }
}

async function adminSaveSettings() {
    const siteName = document.getElementById('settingSiteName')?.value || '';
    const maxUpload = document.getElementById('settingMaxUpload')?.value || '10';

    try {
        const res = await fetch('/api/admin/settings/save', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ site_name: siteName, max_upload_mb: maxUpload })
        });
        const data = await res.json();
        if (data.success) {
            showCyberToast(data.message);
            loadAdminData();
        } else {
            showCyberToast(data.error);
        }
    } catch (err) {
        showCyberToast('Error saving settings: ' + err);
    }
}

async function adminSaveApiKey(key_name, element_id) {
    const key_value = document.getElementById(element_id)?.value || '';
    if (!key_value) {
        showCyberToast('Please enter an API Key value!');
        return;
    }

    try {
        const res = await fetch('/api/admin/apikeys/save', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ key_name, key_value })
        });
        const data = await res.json();
        if (data.success) {
            showCyberToast(data.message);
            loadAdminData();
        } else {
            showCyberToast(data.error);
        }
    } catch (err) {
        showCyberToast('Error saving API key: ' + err);
    }
}

async function loadAdminData() {
    const usersBody = document.getElementById('usersTableBody');
    const logsBody = document.getElementById('auditLogsTableBody');
    const annBody = document.getElementById('announcementsTableBody');
    const catBody = document.getElementById('categoriesTableBody');
    const statUsers = document.getElementById('admStatUsers');
    const statScans = document.getElementById('admStatScans');
    if (!usersBody || !logsBody) return;

    try {
        const res = await fetch('/api/admin/data');
        const data = await res.json();

        if (data.error) {
            usersBody.innerHTML = `<tr><td colspan="8" class="text-red">${escapeHtml(data.error)}</td></tr>`;
            logsBody.innerHTML = `<tr><td colspan="5" class="text-red">${escapeHtml(data.error)}</td></tr>`;
            return;
        }

        if (statUsers) statUsers.textContent = data.users.length;
        if (statScans) statScans.textContent = data.scan_logs.length;

        if (data.dynamic_tools) renderDynamicToolsTable(data.dynamic_tools);
        if (data.news_reports) renderNewsTable(data.news_reports);

        // Render Settings


        if (data.settings) {
            const sName = document.getElementById('settingSiteName');
            const sMax = document.getElementById('settingMaxUpload');
            const sGem = document.getElementById('apiSettingGemini');
            const sHibp = document.getElementById('apiSettingHibp');
            if (sName && data.settings.site_name) sName.value = data.settings.site_name;
            if (sMax && data.settings.max_upload_mb) sMax.value = data.settings.max_upload_mb;
            if (sGem && data.settings.gemini_api_key) sGem.value = data.settings.gemini_api_key;
            if (sHibp && data.settings.hibp_api_key) sHibp.value = data.settings.hibp_api_key;
        }

        // Render Users
        usersBody.innerHTML = data.users.map(u => `
            <tr>
                <td>#${u.id}</td>
                <td class="cyan-txt"><strong>${escapeHtml(u.username)}</strong></td>
                <td>${escapeHtml(u.email)}</td>
                <td><span class="badge-v" style="background:${u.role === 'admin' ? '#ff0055' : (u.role === 'superuser' ? '#ff00ff' : (u.role === 'staff' ? '#eab308' : '#00f3ff'))}; color:#000;">${u.role.toUpperCase()}</span></td>
                <td><span class="badge-v" style="background:${u.is_active ? '#00ff66' : '#ff0055'}; color:#000;">${u.is_active ? 'ACTIVE' : 'DEACTIVATED'}</span></td>
                <td><span style="color:#00ff66; font-size:11px;"><i class="fa-solid fa-circle-check"></i> VERIFIED</span></td>
                <td>${u.created_at}</td>
                <td>
                    <select class="cyber-select" style="padding:2px 6px; font-size:11px;" onchange="adminChangeRole(${u.id}, this.value)">
                        <option value="user" ${u.role === 'user' ? 'selected' : ''}>USER</option>
                        <option value="staff" ${u.role === 'staff' ? 'selected' : ''}>STAFF</option>
                        <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>ADMIN</option>
                        <option value="superuser" ${u.role === 'superuser' ? 'selected' : ''}>SUPERUSER</option>
                    </select>
                    <button class="cyber-btn btn-demo" style="padding:2px 6px; font-size:10px; background:${u.is_active ? '#eab308' : '#00ff66'};" onclick="adminToggleUserStatus(${u.id}, ${u.is_active ? 0 : 1})">
                        <i class="fa-solid ${u.is_active ? 'fa-user-slash' : 'fa-user-check'}"></i>
                    </button>
                    <button class="cyber-btn btn-export" style="padding:2px 6px; font-size:10px; background:#ff0055;" onclick="adminDeleteUser(${u.id})"><i class="fa-solid fa-trash"></i></button>
                </td>
            </tr>
        `).join('');

        // Render Announcements
        if (annBody && data.announcements) {
            annBody.innerHTML = data.announcements.map(a => `
                <tr>
                    <td>#${a.id}</td>
                    <td class="cyan-txt"><strong>${escapeHtml(a.title)}</strong></td>
                    <td><span class="badge-v" style="background:#1e293b; border:1px solid #00f3ff;">${escapeHtml(a.category)}</span></td>
                    <td><span class="badge-v" style="background:${a.is_published ? '#00ff66' : '#ff0055'}; color:#000;">${a.is_published ? 'PUBLISHED' : 'UNPUBLISHED'}</span></td>
                    <td>${a.created_at}</td>
                    <td>
                        <button class="cyber-btn btn-demo" style="padding:2px 8px; font-size:10px; background:${a.is_published ? '#eab308' : '#00ff66'};" onclick="adminToggleAnnouncement(${a.id}, ${a.is_published ? 0 : 1})">
                            ${a.is_published ? 'UNPUBLISH' : 'PUBLISH'}
                        </button>
                    </td>
                </tr>
            `).join('') || '<tr><td colspan="6" class="text-dim">No announcements published yet.</td></tr>';
        }

        // Render Categories
        if (catBody && data.categories) {
            catBody.innerHTML = data.categories.map(c => `
                <tr>
                    <td>#${c.id}</td>
                    <td class="cyan-txt"><strong>${escapeHtml(c.name)}</strong></td>
                    <td><span class="badge-v" style="background:#1e293b; border:1px solid #ff00ff;">${escapeHtml(c.code)}</span></td>
                    <td>${escapeHtml(c.description || '')}</td>
                </tr>
            `).join('');
        }

        // Render Scan Audit Logs
        logsBody.innerHTML = data.scan_logs.map(l => `
            <tr>
                <td style="font-size:11px;">${l.timestamp}</td>
                <td class="yellow-txt"><strong>${escapeHtml(l.username)}</strong></td>
                <td><span class="badge-v" style="background:#1e293b; border:1px solid #00f3ff;">${escapeHtml(l.tool_name)}</span></td>
                <td><code>${escapeHtml(l.input_summary || '')}</code></td>
                <td>${escapeHtml(l.result_summary || '')}</td>
            </tr>
        `).join('');
    } catch (err) {
        usersBody.innerHTML = `<tr><td colspan="8" class="text-red">Error fetching admin data: ${err}</td></tr>`;
    }
}





// 8. Matrix Digital Code Rain Background Effect


function initMatrixRain() {
    const canvas = document.getElementById('matrixCanvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');

    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;

    const characters = '01ABCDEFGHIJKLMNOPQRSTUVWXYZ@#$%&*<>/\\';
    const fontSize = 14;
    const columns = Math.floor(canvas.width / fontSize);

    const rainDrops = Array(columns).fill(1);

    function draw() {
        ctx.fillStyle = 'rgba(7, 10, 18, 0.08)';
        ctx.fillRect(0, 0, canvas.width, canvas.height);

        ctx.fillStyle = '#00f3ff';
        ctx.font = fontSize + 'px Fira Code, monospace';

        for (let i = 0; i < rainDrops.length; i++) {
            const text = characters.charAt(Math.floor(Math.random() * characters.length));
            ctx.fillText(text, i * fontSize, rainDrops[i] * fontSize);

            if (rainDrops[i] * fontSize > canvas.height && Math.random() > 0.975) {
                rainDrops[i] = 0;
            }
            rainDrops[i]++;
        }
    }

    setInterval(draw, 35);

    window.addEventListener('resize', () => {
        canvas.width = window.innerWidth;
        canvas.height = window.innerHeight;
    });
}

// 8. Cyber AI Agent Chat Handlers
function saveGeminiKey() {
    const keyInput = document.getElementById('geminiApiKeyInput');
    const key = keyInput.value.trim();
    const status = document.getElementById('keyStatus');

    if (!key) {
        status.innerHTML = `<span style="color:#ff0055;">⚠️ Please enter a valid Gemini API Key.</span>`;
        return;
    }

    localStorage.setItem('gemini_api_key', key);
    status.innerHTML = `<span style="color:#00ff66;">✅ Live Gemini API Key Saved & Activated!</span>`;
    keyInput.value = '';
}

function quickAskAI(text) {
    document.getElementById('aiInput').value = text;
    askAIAgent();
}

async function askAIAgent() {
    const input = document.getElementById('aiInput');
    const text = input.value.trim();
    if (!text) return;

    const savedKey = localStorage.getItem('gemini_api_key') || '';

    input.value = '';
    const history = document.getElementById('aiChatHistory');

    // Append User Message
    const userDiv = document.createElement('div');
    userDiv.className = 'chat-message user-msg';
    userDiv.innerHTML = `
        <div class="msg-avatar"><i class="fa-solid fa-user cyan-txt"></i></div>
        <div class="msg-content"><strong>You:</strong><br>${escapeHtml(text)}</div>
    `;
    history.appendChild(userDiv);

    // Append Bot Thinking Message
    const botDiv = document.createElement('div');
    botDiv.className = 'chat-message bot-msg';
    botDiv.innerHTML = `
        <div class="msg-avatar"><i class="fa-solid fa-robot text-magenta"></i></div>
        <div class="msg-content"><em><i class="fa-solid fa-spinner fa-spin"></i> CyberSentinel Live Gemini AI is processing query...</em></div>
    `;
    history.appendChild(botDiv);
    history.scrollTop = history.scrollHeight;

    try {
        const res = await fetch('/api/ai/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ prompt: text, api_key: savedKey })
        });
        const data = await res.json();
        const htmlFormatted = typeof marked !== 'undefined' ? marked.parse(data.response) : data.response;
        const modelBadge = data.agent ? `<small style="color:#00f3ff; display:block; margin-bottom:4px;">[${escapeHtml(data.agent)}]</small>` : '';
        botDiv.querySelector('.msg-content').innerHTML = `<strong>CyberSentinel AI Agent:</strong>${modelBadge}${htmlFormatted}`;
    } catch (err) {
        botDiv.querySelector('.msg-content').innerHTML = `<span class="text-red">Error querying AI Agent: ${err}</span>`;
    } finally {
        history.scrollTop = history.scrollHeight;
    }
}

// --- NO-CODE DYNAMIC TOOLS MANAGEMENT ---

async function createDynamicTool() {
    const name = document.getElementById('toolNameInput').value.trim();
    const category = document.getElementById('toolCategoryInput').value;
    const icon = document.getElementById('toolIconInput').value.trim();
    const endpoint_url = document.getElementById('toolEndpointInput').value.trim();
    const description = document.getElementById('toolDescInput').value.trim();

    if (!name || !description) return showCyberToast('Name and Description are required!');

    try {
        const res = await fetch('/api/admin/tools/create', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, category, icon, endpoint_url, description })
        });
        const data = await res.json();
        if (data.success) {
            showCyberToast('🎉 Custom Security Tool Created & Published Successfully!');
            document.getElementById('toolNameInput').value = '';
            document.getElementById('toolDescInput').value = '';
            loadAdminData();
        } else {
            showCyberToast('Error: ' + data.error);
        }
    } catch (e) {
        showCyberToast('Failed to create tool: ' + e);
    }
}

async function toggleDynamicTool(toolId) {
    await fetch('/api/admin/tools/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool_id: toolId })
    });
    loadAdminData();
}

async function deleteDynamicTool(toolId) {
    if (!confirm('Are you sure you want to delete this dynamic custom tool?')) return;
    await fetch('/api/admin/tools/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool_id: toolId })
    });
    loadAdminData();
}

function renderDynamicToolsTable(tools) {
    const tbody = document.getElementById('dynamicToolsTableBody');
    if (!tbody) return;
    if (!tools || !tools.length) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#94a3b8;">No custom security tools created yet.</td></tr>`;
        return;
    }

    tbody.innerHTML = '';
    tools.forEach(t => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><i class="${t.icon || 'fa-solid fa-wrench'} text-cyan" style="font-size:18px;"></i></td>
            <td><strong class="cyan-txt">${escapeHtml(t.name)}</strong></td>
            <td><span class="badge-v" style="background:#0f172a; border:1px solid #00f3ff; color:#00f3ff;">${t.category}</span></td>
            <td style="max-width:250px; font-size:12px; color:#cbd5e1;">${escapeHtml(t.description)}</td>
            <td>
                <span class="badge-v" style="background:${t.is_published ? 'rgba(0,255,102,0.2)' : 'rgba(255,0,85,0.2)'}; color:${t.is_published ? '#00ff66' : '#ff0055'}; border:1px solid ${t.is_published ? '#00ff66' : '#ff0055'};">
                    ${t.is_published ? 'PUBLISHED' : 'UNPUBLISHED'}
                </span>
            </td>
            <td>
                <button class="cyber-btn btn-export" style="font-size:10px; padding:4px 8px;" onclick="toggleDynamicTool(${t.id})">
                    ${t.is_published ? 'UNPUBLISH' : 'PUBLISH'}
                </button>
                <button class="cyber-btn btn-export" style="font-size:10px; padding:4px 8px; background:rgba(255,0,85,0.2); color:#ff0055;" onclick="deleteDynamicTool(${t.id})">
                    DELETE
                </button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

// --- NO-CODE CYBER NEWS & CMS MANAGEMENT ---

async function createNewsReport() {
    const title = document.getElementById('newsTitleInput').value.trim();
    const category = document.getElementById('newsCategoryInput').value;
    const author = document.getElementById('newsAuthorInput').value.trim();
    const summary = document.getElementById('newsSummaryInput').value.trim();
    const full_content = document.getElementById('newsContentInput').value.trim();

    if (!title || !summary || !full_content) return showCyberToast('Title, Summary, and Content are required!');

    try {
        const res = await fetch('/api/admin/news/create', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ title, category, author, summary, full_content })
        });
        const data = await res.json();
        if (data.success) {
            showCyberToast('🎉 Cyber Security News Report Published Successfully!');
            document.getElementById('newsTitleInput').value = '';
            document.getElementById('newsSummaryInput').value = '';
            document.getElementById('newsContentInput').value = '';
            loadAdminData();
            loadUserCyberNews();
        } else {
            showCyberToast('Error: ' + data.error);
        }
    } catch (e) {
        showCyberToast('Failed to publish news report: ' + e);
    }
}

async function toggleNewsStatus(reportId) {
    await fetch('/api/admin/news/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report_id: reportId })
    });
    loadAdminData();
    loadUserCyberNews();
}

async function deleteNewsReport(reportId) {
    if (!confirm('Are you sure you want to delete this news report?')) return;
    await fetch('/api/admin/news/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report_id: reportId })
    });
    loadAdminData();
    loadUserCyberNews();
}


function renderNewsTable(reports) {
    const tbody = document.getElementById('newsTableBody');
    if (!tbody) return;
    if (!reports || !reports.length) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#94a3b8;">No security news reports published yet.</td></tr>`;
        return;
    }

    tbody.innerHTML = '';
    reports.forEach(r => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td style="font-size:11px; color:#94a3b8;">${r.created_at.split(' ')[0]}</td>
            <td><strong class="magenta-txt">${escapeHtml(r.title)}</strong></td>
            <td><span class="badge-v" style="background:#0f172a; border:1px solid #ff00ff; color:#ff00ff;">${r.category}</span></td>
            <td style="font-size:12px; color:#cbd5e1;">${escapeHtml(r.author)}</td>
            <td>
                <span class="badge-v" style="background:${r.is_published ? 'rgba(0,255,102,0.2)' : 'rgba(255,0,85,0.2)'}; color:${r.is_published ? '#00ff66' : '#ff0055'}; border:1px solid ${r.is_published ? '#00ff66' : '#ff0055'};">
                    ${r.is_published ? 'PUBLISHED' : 'UNPUBLISHED'}
                </span>
            </td>
            <td>
                <button class="cyber-btn btn-export" style="font-size:10px; padding:4px 8px;" onclick="toggleNewsStatus(${r.id})">
                    ${r.is_published ? 'UNPUBLISH' : 'PUBLISH'}
                </button>
                <button class="cyber-btn btn-export" style="font-size:10px; padding:4px 8px; background:rgba(255,0,85,0.2); color:#ff0055;" onclick="deleteNewsReport(${r.id})">
                    DELETE
                </button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

let currentNewsReports = [];

async function loadUserCyberNews() {
    const grid = document.getElementById('userNewsGrid');
    const previewGrid = document.getElementById('dashboardNewsPreviewGrid');

    try {
        const res = await fetch('/api/v1/news');
        const data = await res.json();
        currentNewsReports = data.news_reports || [];

        const statCount = document.getElementById('statNewsCount');
        if (statCount) statCount.textContent = currentNewsReports.length + ' REPORTS LIVE';

        // Populate Featured Hero Card (First Published Report)
        if (currentNewsReports.length > 0) {
            const firstReport = currentNewsReports[currentNewsReports.length - 1] || currentNewsReports[0];
            const fTitle = document.getElementById('featuredNewsTitle');
            const fSummary = document.getElementById('featuredNewsSummary');
            const fAuthor = document.getElementById('featuredNewsAuthor');
            const fDate = document.getElementById('featuredNewsDate');
            const fBtn = document.getElementById('featuredNewsBtn');

            if (fTitle) fTitle.textContent = firstReport.title;
            if (fSummary) fSummary.textContent = firstReport.summary;
            if (fAuthor) fAuthor.innerHTML = `<i class="fa-solid fa-user-shield"></i> ${escapeHtml(firstReport.author)}`;
            if (fDate) fDate.textContent = firstReport.created_at.split(' ')[0];
            if (fBtn) fBtn.onclick = () => openNewsModal(firstReport.id);
        }

        // Render Main News Tab Grid


        if (grid) {
            if (!currentNewsReports.length) {
                grid.innerHTML = `<div class="cyber-card full-width" style="text-align:center; padding:32px; color:#94a3b8;"><i class="fa-solid fa-rss" style="font-size:32px; display:block; margin-bottom:8px;"></i>No active security advisories published at this moment.</div>`;
            } else {
                grid.innerHTML = '';
                currentNewsReports.forEach(r => {
                    const card = document.createElement('div');
                    card.className = 'cyber-card';
                    card.style.cssText = 'display:flex; flex-direction:column; justify-content:space-between; border-color:rgba(255,0,127,0.3);';
                    card.innerHTML = `
                        <div>
                            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                                <span class="badge-v" style="background:#0f172a; border:1px solid #ff00ff; color:#ff00ff; font-size:10px;">${escapeHtml(r.category)}</span>
                                <span style="font-size:10px; color:#94a3b8; font-family:'Fira Code', monospace;"><i class="fa-solid fa-clock"></i> ${r.created_at.split(' ')[0]}</span>
                            </div>
                            <h3 style="font-family:'Orbitron', sans-serif; font-size:15px; color:#fff; margin-bottom:8px; line-height:1.3;">${escapeHtml(r.title)}</h3>
                            <p style="font-size:12px; color:#cbd5e1; margin-bottom:12px; line-height:1.4;">${escapeHtml(r.summary)}</p>
                        </div>
                        <div style="border-top:1px solid rgba(255,255,255,0.1); padding-top:10px; display:flex; justify-content:space-between; align-items:center;">
                            <span style="font-size:11px; color:var(--neon-cyan); font-family:'Fira Code', monospace;"><i class="fa-solid fa-user-shield"></i> ${escapeHtml(r.author)}</span>
                            <button class="cyber-btn btn-export" style="font-size:10px; padding:4px 10px; background:linear-gradient(135deg, rgba(255,0,127,0.2), rgba(121,40,202,0.2)); border-color:#ff00ff; color:#ff00ff;" onclick="openNewsModal(${r.id})">
                                <i class="fa-solid fa-book-open"></i> READ ADVISORY
                            </button>
                        </div>
                    `;
                    grid.appendChild(card);
                });
            }
        }

        // Render Dashboard Preview Grid (Top 3 items)
        if (previewGrid) {
            if (!currentNewsReports.length) {
                previewGrid.innerHTML = `<div style="color:#94a3b8; font-size:12px;">No security threat bulletins published.</div>`;
            } else {
                previewGrid.innerHTML = '';
                currentNewsReports.slice(0, 3).forEach(r => {
                    const card = document.createElement('div');
                    card.style.cssText = 'background:rgba(15,23,42,0.8); border:1px solid rgba(255,0,127,0.3); border-radius:8px; padding:14px; display:flex; flex-direction:column; justify-content:space-between;';
                    card.innerHTML = `
                        <div>
                            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                                <span style="font-size:9px; background:rgba(255,0,255,0.1); color:#ff00ff; border:1px solid #ff00ff; padding:2px 6px; border-radius:4px; font-family:'Fira Code', monospace;">${escapeHtml(r.category)}</span>
                                <span style="font-size:10px; color:#94a3b8;">${r.created_at.split(' ')[0]}</span>
                            </div>
                            <h4 style="font-family:'Orbitron', sans-serif; font-size:13px; color:#fff; margin-bottom:6px; line-height:1.3;">${escapeHtml(r.title)}</h4>
                            <p style="font-size:11px; color:#cbd5e1; margin-bottom:10px; line-height:1.3;">${escapeHtml(r.summary)}</p>
                        </div>
                        <button class="cyber-btn btn-demo" style="font-size:10px; padding:4px 8px; width:100%; border-color:#ff00ff; color:#ff00ff;" onclick="openNewsModal(${r.id})">
                            <i class="fa-solid fa-newspaper"></i> READ FULL ARTICLE
                        </button>
                    `;
                    previewGrid.appendChild(card);
                });
            }
        }

    } catch (e) {
        if (grid) grid.innerHTML = `<div class="cyber-card full-width text-red">Failed to load news: ${e}</div>`;
    }
}

async function openNewsModal(reportId) {
    if (!currentNewsReports || !currentNewsReports.length) {
        try {
            const res = await fetch('/api/v1/news');
            const data = await res.json();
            currentNewsReports = data.news_reports || [];
        } catch(e) {
            console.error('Error fetching news:', e);
        }
    }

    let report = null;
    if (reportId !== undefined && reportId !== null) {
        report = currentNewsReports.find(r => r.id == reportId);
    }
    if (!report && currentNewsReports.length > 0) {
        report = currentNewsReports[0];
    }

    if (!report) {
        return showCyberToast('No security advisories available right now.', 'error');
    }

    const titleEl = document.getElementById('newsModalTitle');
    const catEl = document.getElementById('newsModalCategory');
    const authEl = document.getElementById('newsModalAuthor');
    const dateEl = document.getElementById('newsModalDate');
    const summaryEl = document.getElementById('newsModalSummary');
    const contentEl = document.getElementById('newsModalContent');

    if (titleEl) titleEl.textContent = report.title;
    if (catEl) catEl.textContent = report.category;
    if (authEl) authEl.textContent = report.author;
    if (dateEl) dateEl.textContent = report.created_at;
    if (summaryEl) summaryEl.textContent = report.summary || 'Threat Advisory Bulletin published by SOC Security Team.';
    if (contentEl) contentEl.textContent = report.full_content;

    const modal = document.getElementById('newsModal');
    if (modal) {
        modal.classList.remove('hidden');
        modal.style.display = 'flex';
        modal.style.opacity = '1';
        modal.style.visibility = 'visible';
    }
}

function closeNewsModal() {
    const modal = document.getElementById('newsModal');
    if (modal) {
        modal.classList.add('hidden');
        modal.style.display = 'none';
        modal.style.visibility = 'hidden';
    }
}









