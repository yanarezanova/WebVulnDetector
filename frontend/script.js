// Базовый URL backend. Если фронт крутится в том же origin через Nginx — можно оставить пустую строку.
const API_BASE = "http://localhost:8000";

const form = document.getElementById("scanForm");
const statusCard = document.getElementById("statusCard");
const summaryCard = document.getElementById("summaryCard");
const scanIdText = document.getElementById("scanIdText");
const scanStatusText = document.getElementById("scanStatusText");
const scanProgress = document.getElementById("scanProgress");
const statusDetails = document.getElementById("statusDetails");
const vulnTableBody = document.querySelector("#vulnTable tbody");
const downloadReportBtn = document.getElementById("downloadReportBtn");

const sumCritical = document.getElementById("sumCritical");
const sumHigh = document.getElementById("sumHigh");
const sumMedium = document.getElementById("sumMedium");
const sumLow = document.getElementById("sumLow");
const sumInfo = document.getElementById("sumInfo");

let currentScanId = null;
let statusPollTimer = null;

form.addEventListener("submit", async (e) => {
    e.preventDefault();

    const projectName = document.getElementById("projectName").value;
    const codeFileInput = document.getElementById("codeFile");
    const chkSast = document.getElementById("chkSast").checked;
    const chkDast = document.getElementById("chkDast").checked;
    const chkMl = document.getElementById("chkMl").checked;
    const targetUrl = document.getElementById("targetUrl").value.trim();

    if (!codeFileInput.files.length) {
        alert("Выберите файл для анализа");
        return;
    }
    if (chkDast && !targetUrl) {
        alert("Для DAST необходимо указать Target URL");
        return;
    }

    const file = codeFileInput.files[0];

    const formData = new FormData();
    formData.append("project_name", projectName);
    formData.append("code_file", file);
    formData.append("analyze_sast", String(chkSast));
    formData.append("analyze_dast", String(chkDast));
    formData.append("analyze_ml", String(chkMl));
    if (chkDast) {
        formData.append("target_url", targetUrl);
    }

    try {
        setScanUIState("starting");

        const resp = await fetch(`${API_BASE}/api/scans/start?analyze_sast=${chkSast}&analyze_dast=${chkDast}&analyze_ml=${chkMl}`, {
            method: "POST",
            body: formData,
        });

        if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            throw new Error(err.detail || `HTTP ${resp.status}`);
        }

        const data = await resp.json();
        currentScanId = data.scan_id;
        scanIdText.textContent = currentScanId;
        statusDetails.textContent = "Скан запущен, ожидаем результаты...";
        scanStatusText.textContent = data.status || "started";
        updateProgressByStatus("running");

        statusCard.style.display = "block";
        summaryCard.style.display = "none";
        downloadReportBtn.disabled = true;

        // Стартуем опрос статуса
        if (statusPollTimer) {
            clearInterval(statusPollTimer);
        }
        statusPollTimer = setInterval(pollScanStatus, 3000);
    } catch (err) {
        console.error(err);
        alert("Ошибка при запуске скана: " + err.message);
        setScanUIState("idle");
    }
});

function setScanUIState(state) {
    const startBtn = document.getElementById("startBtn");
    if (state === "starting" || state === "running") {
        startBtn.disabled = true;
        scanProgress.classList.add("progress-bar-striped", "progress-bar-animated");
    } else {
        startBtn.disabled = false;
        scanProgress.classList.remove("progress-bar-striped", "progress-bar-animated");
    }
}

function updateProgressByStatus(status) {
    let value = 0;
    if (status === "pending") value = 10;
    else if (status === "running") value = 50;
    else if (status === "completed") value = 100;
    else if (status === "failed") value = 100;

    scanProgress.style.width = `${value}%`;
}

async function pollScanStatus() {
    if (!currentScanId) return;

    try {
        const resp = await fetch(`${API_BASE}/api/scans/${currentScanId}/status`);
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const data = await resp.json();

        const status = data.status || "unknown";
        scanStatusText.textContent = status;
        updateProgressByStatus(status);

        if (status === "completed" || status === "failed") {
            clearInterval(statusPollTimer);
            statusPollTimer = null;
            setScanUIState("idle");

            if (status === "completed") {
                statusDetails.textContent = "Скан завершён. Загружаем результаты...";
                await loadVulnerabilities(currentScanId);
                downloadReportBtn.disabled = false;
            } else {
                statusDetails.textContent = "Скан завершился с ошибкой. Подробности см. в логах.";
            }
        } else {
            statusDetails.textContent = `Скан в процессе... (${status})`;
        }
    } catch (err) {
        console.error(err);
        statusDetails.textContent = "Ошибка при получении статуса скана";
    }
}

async function loadVulnerabilities(scanId) {
    try {
        const resp = await fetch(`${API_BASE}/api/scans/${scanId}/vulnerabilities`);
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const vulns = await resp.json();

        // Очистка таблицы
        vulnTableBody.innerHTML = "";

        const summary = {
            Critical: 0,
            High: 0,
            Medium: 0,
            Low: 0,
            Info: 0,
        };

        vulns.forEach((v, idx) => {
            const tr = document.createElement("tr");

            const sev = (v.severity || "").trim() || "Info";
            if (summary.hasOwnProperty(sev)) {
                summary[sev] += 1;
            } else {
                summary.Info += 1;
            }

            const risk = v.risk_score != null ? v.risk_score.toFixed(1) : "";
            const cvss = v.cvss_score != null ? v.cvss_score.toFixed(1) : "";

            tr.innerHTML = `
                <td>${idx + 1}</td>
                <td>${escapeHtml(v.vuln_type || "")}</td>
                <td><span class="badge severity-badge-${sev}">${sev}</span></td>
                <td>${escapeHtml(v.affected_file || "")}</td>
                <td>${v.line_number != null ? v.line_number : ""}</td>
                <td>${escapeHtml(v.source || "")}</td>
                <td>${risk}</td>
                <td>${cvss}</td>
                <td>${escapeHtml(v.cwe_id || "")}</td>
                <td>${escapeHtml((v.description || "").slice(0, 200))}</td>
            `;
            vulnTableBody.appendChild(tr);
        });

        sumCritical.textContent = summary.Critical;
        sumHigh.textContent = summary.High;
        sumMedium.textContent = summary.Medium;
        sumLow.textContent = summary.Low;
        sumInfo.textContent = summary.Info;

        summaryCard.style.display = "block";
    } catch (err) {
        console.error(err);
        alert("Ошибка при загрузке уязвимостей: " + err.message);
    }
}

// Простая защита от XSS в таблице
function escapeHtml(str) {
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

// Кнопка скачивания отчёта
downloadReportBtn.addEventListener("click", () => {
    if (!currentScanId) return;
    const url = `${API_BASE}/api/scans/${currentScanId}/report`;
    window.open(url, "_blank");
});
