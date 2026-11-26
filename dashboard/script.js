
const API = "http://127.0.0.1:8000";

// ==========================================
// 1. LOAD DASHBOARD DATA
// ==========================================

async function loadDashboard() {
    try {
        const [
            eventsResponse,
            alertsResponse,
            apiKeysResponse
        ] = await Promise.all([
            fetch(`${API}/events`),
            fetch(`${API}/alerts/managed`),
            fetch(`${API}/api-keys`)
        ]);

        if (
            !eventsResponse.ok ||
            !alertsResponse.ok ||
            !apiKeysResponse.ok
        ) {
            throw new Error("Could not load dashboard data");
        }

        const events = await eventsResponse.json();
        const alerts = await alertsResponse.json();
        const apiKeys = await apiKeysResponse.json();

        // Dashboard statistics
        document.getElementById("totalEvents").textContent =
            events.length;

        document.getElementById("totalAlerts").textContent =
            alerts.length;

        document.getElementById("criticalAlerts").textContent =
            alerts.filter(
                alert => alert.severity === "CRITICAL"
            ).length;

        document.getElementById("investigatingAlerts").textContent =
            alerts.filter(
                alert => alert.status === "INVESTIGATING"
            ).length;


        // ==========================================
        // 2. SECURITY ALERTS TABLE
        // ==========================================

        const alertsTable =
            document.getElementById("alertsTable");

        alertsTable.innerHTML = alerts.slice(0, 10).map(alert => `
            <tr>
                <td>${escapeHTML(alert.api_key_id)}</td>

                <td>${escapeHTML(alert.alert_type)}</td>

                <td>${alert.risk_score}</td>

                <td class="severity-${escapeHTML(alert.severity)}">
                    ${escapeHTML(alert.severity)}
                </td>

                <td>${escapeHTML(alert.status)}</td>

                <td>
                    <select id="status-${escapeHTML(alert.alert_id)}">
                        <option value="NEW"
                            ${alert.status === "NEW" ? "selected" : ""}>
                            NEW
                        </option>

                        <option value="INVESTIGATING"
                            ${alert.status === "INVESTIGATING" ? "selected" : ""}>
                            INVESTIGATING
                        </option>

                        <option value="RESOLVED"
                            ${alert.status === "RESOLVED" ? "selected" : ""}>
                            RESOLVED
                        </option>
                    </select>

                    <button onclick="updateAlertStatus('${escapeHTML(alert.alert_id)}')">
                        Update
                    </button>

                    <button onclick="addInvestigationNote('${escapeHTML(alert.alert_id)}')">
                        Add Note
                    </button>
                </td>
            </tr>
        `).join("") || `
            <tr>
                <td colspan="6">No alerts found</td>
            </tr>
        `;


        // ==========================================
        // 3. API EVENTS TABLE
        // ==========================================

        const eventsTable =
            document.getElementById("eventsTable");

        eventsTable.innerHTML = events.slice(0, 10).map(event => `
            <tr>
                <td>${escapeHTML(event.api_key_id)}</td>

                <td>${escapeHTML(event.source_ip)}</td>

                <td>${escapeHTML(event.endpoint)}</td>

                <td>${escapeHTML(event.method)}</td>

                <td>${event.status_code}</td>
            </tr>
        `).join("") || `
            <tr>
                <td colspan="5">No events found</td>
            </tr>
        `;


        
// ==========================================
// 4. API KEY MANAGEMENT TABLE
// ==========================================

const apiKeysTable =
    document.getElementById("apiKeysTable");

apiKeysTable.innerHTML = apiKeys.map(key => `
    <tr>
        <td>${escapeHTML(key.api_key_id)}</td>

        <td>${escapeHTML(key.owner)}</td>

        <td>${escapeHTML(key.environment)}</td>

        <td>${escapeHTML(key.status)}</td>

        <td>${escapeHTML(key.expires_at || "Not set")}</td>

        <td>${escapeHTML(key.last_rotated_at || "Not recorded")}</td>

        <td>
            ${
                key.status === "ACTIVE"
                ? `<button onclick="updateAPIKeyStatus('${escapeHTML(key.api_key_id)}', 'INACTIVE')">Deactivate</button>`
                : key.status === "INACTIVE"
                ? `<button onclick="updateAPIKeyStatus('${escapeHTML(key.api_key_id)}', 'ACTIVE')">Activate</button>`
                : "No actions available"
            }

            ${
                key.status === "ACTIVE"
                ? `<button onclick="rotateAPIKey('${escapeHTML(key.api_key_id)}')">Rotate</button>`
                : ""
            }
        </td>
    </tr>
`).join("") || `
    <tr>
        <td colspan="7">No API keys registered</td>
    </tr>
`;


    } catch (error) {

        console.error("Dashboard loading error:", error);

        document.getElementById("totalEvents").textContent = "Error";
        document.getElementById("totalAlerts").textContent = "Error";
    }
}


// ==========================================
// 5. RISK SCORE CHECKER
// ==========================================

async function checkRisk() {

    const apiKey =
        document.getElementById("apiKeyInput").value.trim();

    const result =
        document.getElementById("riskResult");

    if (!apiKey) {
        result.textContent = "Please enter an API key ID.";
        return;
    }

    try {

        const response = await fetch(
            `${API}/risk/${encodeURIComponent(apiKey)}`
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Risk check failed");
        }

        result.textContent =
            `Risk Score: ${data.risk_score}/100 | Severity: ${data.severity} | Alerts: ${data.total_alerts}`;

    } catch (error) {

        result.textContent = error.message;
    }
}


// ==========================================
// 6. HTML ESCAPE FUNCTION
// ==========================================

function escapeHTML(value) {

    return String(value).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}


// ==========================================
// 7. UPDATE ALERT STATUS
// ==========================================

async function updateAlertStatus(alertId) {

    const statusElement =
        document.getElementById(`status-${alertId}`);

    if (!statusElement) {
        alert("Could not find alert status.");
        return;
    }

    const selectedStatus = statusElement.value;

    try {

        const response = await fetch(
            `${API}/alerts/${encodeURIComponent(alertId)}/status`,
            {
                method: "PATCH",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    status: selectedStatus
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Status update failed");
        }

        alert("Alert status updated successfully!");

        loadDashboard();

    } catch (error) {

        alert(error.message);
    }
}


// ==========================================
// 8. ADD INVESTIGATION NOTES
// ==========================================

async function addInvestigationNote(alertId) {

    const notes = prompt("Enter your investigation notes:");

    if (!notes || !notes.trim()) {
        return;
    }

    try {

        const response = await fetch(
            `${API}/alerts/${encodeURIComponent(alertId)}/notes`,
            {
                method: "PATCH",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    notes: notes.trim()
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Saving notes failed");
        }

        alert("Investigation notes saved successfully!");

        loadDashboard();

    } catch (error) {

        alert(error.message);
    }
}


// ==========================================
// 9. REAL-TIME WEBSOCKET CONNECTION
// ==========================================

const socket = new WebSocket(
    "ws://127.0.0.1:8000/ws/alerts"
);

socket.onopen = function () {

    console.log(
        "KeySentry real-time connection established"
    );
};

socket.onmessage = function (event) {

    const alertData = JSON.parse(event.data);

    console.log("NEW SECURITY ALERT:", alertData);

    alertNotification(alertData);

    loadDashboard();
};

socket.onclose = function () {

    console.log("WebSocket disconnected");
};

socket.onerror = function (error) {

    console.error("WebSocket error:", error);
};


// ==========================================
// 10. SECURITY ALERT NOTIFICATION
// ==========================================

function alertNotification(alertData) {

    const notification =
        document.createElement("div");

    notification.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        background: #991b1b;
        color: white;
        padding: 18px;
        border-radius: 10px;
        z-index: 9999;
        max-width: 350px;
        box-shadow: 0 4px 15px rgba(0,0,0,0.4);
    `;

    const heading =
        document.createElement("strong");

    heading.textContent =
        "🚨 NEW SECURITY ALERT";

    const details =
        document.createElement("p");

    details.textContent =
        `${alertData.alert_type} | ${alertData.api_key_id} | Risk: ${alertData.risk_score}/100`;

    notification.append(heading, details);

    document.body.appendChild(notification);

    setTimeout(() => {
        notification.remove();
    }, 8000);
}


// ==========================================
// 11. INITIAL DASHBOARD LOAD
// ==========================================

loadDashboard();


// Refresh dashboard every 10 seconds
setInterval(loadDashboard, 10000);



// ==========================================
// 12. UPDATE API KEY STATUS
// ==========================================

async function updateAPIKeyStatus(apiKeyId, newStatus) {

    const confirmed = confirm(
        `Are you sure you want to change ${apiKeyId} to ${newStatus}?`
    );

    if (!confirmed) {
        return;
    }

    try {
        const response = await fetch(
            `${API}/api-keys/${encodeURIComponent(apiKeyId)}/status`,
            {
                method: "PATCH",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    status: newStatus
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.detail || "API key status update failed"
            );
        }

        alert(`API key status changed to ${newStatus} successfully!`);

        loadDashboard();

    } catch (error) {
        alert(error.message);
        console.error(error);
    }
}


// ==========================================
// 13. RECORD API KEY ROTATION
// ==========================================

async function rotateAPIKey(apiKeyId) {

    const confirmed = confirm(
        `Record a rotation date for ${apiKeyId}?`
    );

    if (!confirmed) {
        return;
    }

    try {
        const response = await fetch(
            `${API}/api-keys/${encodeURIComponent(apiKeyId)}/rotate`,
            {
                method: "PATCH",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    last_rotated_at: new Date().toISOString()
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.detail || "API key rotation update failed"
            );
        }

        alert("API key rotation date recorded successfully!");

        loadDashboard();

    } catch (error) {
        alert(error.message);
        console.error(error);
    }
}
