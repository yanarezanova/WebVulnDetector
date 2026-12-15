
const form = document.getElementById("scanForm");
const startBtn = document.getElementById("startBtn");
const currentProjectName = document.getElementById("currentProjectName");
const historyTable = document.getElementById("scanHistoryTable");
const historyRows = document.getElementById("scanHistoryRows");
const historyMessage = document.getElementById("scanHistoryMessage");
const statusCard = document.getElementById("statusCard");
const summaryCard = document.getElementById("summaryCard");
const scanIdText = document.getElementById("scanIdText");
const scanStatusText = document.getElementById("scanStatusText");
const scanProgress = document.getElementById("scanProgress");
const statusDetails = document.getElementById("statusDetails");
const findingList = document.getElementById("findingList");
const findingFilters = document.getElementById("findingFilters");
const toolResults = document.getElementById("toolResults");
const scannerReport = document.getElementById("scannerReport");
const reportFilter = document.getElementById("reportFilter");
const reportFilterMessage = document.getElementById("reportFilterMessage");
const SCANNER_NAMES = {bandit: "Bandit", semgrep: "Semgrep", zap: "ZAP", openvas: "OpenVAS"};
const SCANNER_AREAS = {bandit: "code", semgrep: "code", zap: "web", openvas: "environment"};
const SCANNER_BY_SOURCE = {SAST: "bandit", Semgrep: "semgrep", DAST: "zap", Infrastructure: "openvas"};
const CATEGORY_METHODS = {
    bandit_rule: "По правилу Bandit",
    zap_rule: "По правилу ZAP",
    scanner_cwe: "По CWE анализатора",
    keywords: "По ключевым словам",
    human_label: "Подтверждено вручную",
};
const REPORT_ORIGINS = {generated: "проверка", imported: "импорт", legacy: "из прежней истории"};
const downloadReportBtn = document.getElementById("downloadReportBtn");
const reportImportForms = document.querySelectorAll("[data-report-endpoint]");
const greenboneForm = document.getElementById("greenboneForm");
const greenboneSelection = document.getElementById("greenboneSelection");
const greenboneReport = document.getElementById("greenboneReport");
const greenbonePassword = document.getElementById("greenbonePassword");
const greenboneMessage = document.getElementById("greenboneMessage");
const greenboneList = document.getElementById("greenboneList");
const greenbonePull = document.getElementById("greenbonePull");
const greenbonePanel = document.getElementById("greenbonePanel");
const greenboneTaskStatus = document.getElementById("greenboneTaskStatus");
const greenboneTaskSelection = document.getElementById("greenboneTaskSelection");
const greenboneTask = document.getElementById("greenboneTask");
const greenboneTasks = document.getElementById("greenboneTasks");
const greenboneLink = document.getElementById("greenboneLink");
const greenboneResume = document.getElementById("greenboneResume");
const GREENBONE_STATES = {
    new: "Создано", requested: "В очереди", queued: "В очереди", running: "Выполняется",
    processing: "Обработка результатов", finishing: "Обработка результатов", done: "Завершено",
    stopped: "Остановлено", interrupted: "Прервано", paused: "Приостановлено",
};
const GREENBONE_WAITING_STATES = new Set(["new", "requested", "queued", "running", "processing", "finishing", "paused", "done"]);
let greenboneTimer;
let greenbonePending = false;
let comparedTopicFinding = null;

function setReportTopic(finding) {
    comparedTopicFinding = finding;
    downloadReportBtn.textContent = finding ? "Скачать PDF с подсказками и сравнением" : "Скачать PDF с подсказками";
    for (const button of findingList.querySelectorAll("[data-include-topic]")) {
        const included = button.dataset.includeTopic === finding;
        button.setAttribute("aria-pressed", String(included));
        button.textContent = included ? "Убрать подсказку из PDF" : "Добавить подсказку в PDF";
    }
}

const sumCritical = document.getElementById("sumCritical");
const sumHigh = document.getElementById("sumHigh");
const sumMedium = document.getElementById("sumMedium");
const sumLow = document.getElementById("sumLow");
const sumInfo = document.getElementById("sumInfo");

const ACTIVE_SCAN_KEY = "webvuln.currentScanId";
const STATE_LABELS = {
    pending: "В очереди",
    running: "Выполняется",
    completed: "Завершено",
    partial: "Частичный результат",
    failed: "Ошибка",
    interrupted: "Прервано",
};
const ACTIVE_STATES = new Set(["pending", "running"]);
const SEVERITY_LABELS = {Critical: "Критическая", High: "Высокая", Medium: "Средняя", Low: "Низкая", Info: "Информация"};
const dateFormat = new Intl.DateTimeFormat("ru-RU", {dateStyle: "short", timeStyle: "short"});
const dashboard = document.getElementById("dashboard");
const dashboardMessage = document.getElementById("dashboardMessage");
const accountMessage = document.getElementById("accountMessage");
const accountEmail = document.getElementById("accountEmail");
const addEmailPanel = document.getElementById("addEmailPanel");
const claimHistory = document.getElementById("claimHistory");
const openAdmin = document.getElementById("openAdmin");
const adminPanel = document.getElementById("adminPanel");
const adminMessage = document.getElementById("adminMessage");
let account = null;
let adminPage = 1;
let selectedScan = null;
let statusPollTimer = null;
let historyRefreshTimer = null;
let historyRequest = 0;

function rememberSelection(scanId) {
    try {
        if (scanId) sessionStorage.setItem(ACTIVE_SCAN_KEY, scanId);
        else sessionStorage.removeItem(ACTIVE_SCAN_KEY);
    } catch {
        // Текущая вкладка работает и при недоступном хранилище.
    }
}

function goToSignIn() {
    dashboard.hidden = true;
    rememberSelection(null);
    window.location.replace("/account.html");
}

function updateSelectionInHistory() {
    for (const button of historyRows.querySelectorAll("button[data-scan-id]")) {
        const selected = button.dataset.scanId === selectedScan?.id;
        button.classList.toggle("btn-primary", selected);
        button.classList.toggle("btn-outline-primary", !selected);
        if (selected) button.setAttribute("aria-current", "true");
        else button.removeAttribute("aria-current");
    }
}

function formatScanDate(value) {
    if (!value) return "—";
    const date = new Date(/[zZ]|[+-]\d{2}:\d{2}$/.test(value) ? value : value + "Z");
    return Number.isNaN(date.getTime()) ? "—" : dateFormat.format(date);
}

async function loadScanHistory() {
    const request = ++historyRequest;
    clearTimeout(historyRefreshTimer);
    try {
        const response = await fetch("/api/scans/");
        if (request !== historyRequest) return;
        if (response.status === 401) return goToSignIn();
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const entries = await response.json();
        if (request !== historyRequest) return;

        const focusedScanId = historyRows.contains(document.activeElement)
            ? document.activeElement.dataset.scanId
            : null;
        let buttonToFocus;
        const rows = entries.map(entry => {
            const row = document.createElement("tr");
            row.insertCell().textContent = entry.project_name;
            row.insertCell().textContent = STATE_LABELS[entry.status] || "Статус неизвестен";
            row.insertCell().textContent = formatScanDate(entry.uploaded_at);
            const button = document.createElement("button");
            button.type = "button";
            button.className = "btn btn-sm btn-outline-primary";
            button.textContent = "Открыть";
            button.dataset.scanId = entry.id;
            if (entry.id === focusedScanId) buttonToFocus = button;
            button.setAttribute("aria-label", `Открыть задание «${entry.project_name}»`);
            button.addEventListener("click", () => trackScan(entry.id));
            row.insertCell().append(button);
            return row;
        });
        historyRows.replaceChildren(...rows);
        historyTable.hidden = rows.length === 0;
        historyMessage.textContent = rows.length ? "" : "У вас пока нет проверок.";
        updateSelectionInHistory();
        buttonToFocus?.focus({preventScroll: true});
        if (entries.some(entry => ACTIVE_STATES.has(entry.status))) {
            historyRefreshTimer = setTimeout(loadScanHistory, 6000);
        }
    } catch (error) {
        if (request !== historyRequest) return;
        console.error(error);
        historyMessage.textContent = "Не удалось обновить список заданий.";
    }
}

document.getElementById("refreshScanHistory").addEventListener("click", loadScanHistory);

async function accountApi(path, method = "GET", data) {
    const request = {method};
    if (data !== undefined) {
        request.headers = {"Content-Type": "application/json"};
        request.body = JSON.stringify(data);
    }
    const response = await fetch(path, request);
    if (!response.ok) {
        const error = await response.json().catch(() => ({}));
        throw new Error(typeof error.detail === "string" ? error.detail : `HTTP ${response.status}`);
    }
    return response.status === 204 ? null : response.json();
}

async function showAccount() {
    const response = await fetch("/api/auth/me");
    if (response.status === 401) {
        goToSignIn();
        return false;
    }
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    account = await response.json();
    const legacy = await accountApi("/api/scans/legacy-count");
    document.getElementById("accountActions").hidden = false;
    document.getElementById("accountIdentity").textContent = account.username;
    accountEmail.textContent = account.email || "";
    accountEmail.hidden = !account.email;
    addEmailPanel.hidden = Boolean(account.email);
    openAdmin.hidden = account.role !== "admin";
    claimHistory.hidden = !legacy.legacy_scans;
    startBtn.disabled = false;
    accountMessage.textContent = legacy.legacy_scans
        ? `В этом браузере есть прежние проверки (${legacy.legacy_scans}). Их можно перенести в учётную запись.`
        : "";
    dashboardMessage.hidden = true;
    dashboard.hidden = false;
    return true;
}

document.getElementById("addEmailForm").addEventListener("submit", async event => {
    event.preventDefault();
    const emailForm = event.currentTarget;
    const button = emailForm.querySelector("button");
    button.disabled = true;
    try {
        await accountApi("/api/auth/email", "PATCH", {
            email: document.getElementById("contactEmail").value,
            password: document.getElementById("contactPassword").value,
        });
        emailForm.reset();
        if (await showAccount()) accountMessage.textContent = "Email сохранён.";
    } catch (error) {
        accountMessage.textContent = error.message;
    } finally {
        button.disabled = false;
    }
});

document.getElementById("signOut").addEventListener("click", async () => {
    try {
        await accountApi("/api/auth/logout", "POST");
        goToSignIn();
    } catch (error) {
        accountMessage.textContent = error.message;
    }
});

claimHistory.addEventListener("click", async () => {
    claimHistory.disabled = true;
    try {
        const result = await accountApi("/api/scans/claim-legacy", "POST");
        if (!await showAccount()) return;
        accountMessage.textContent = `Перенесено проверок — ${result.claimed}.`;
        await loadScanHistory();
    } catch (error) {
        accountMessage.textContent = error.message;
    } finally {
        claimHistory.disabled = false;
    }
});

const AUDIT_LABELS = {
    account_registered: "Регистрация", account_email_added: "Добавление email", administrator_created: "Создание администратора",
    login: "Вход", logout: "Выход", legacy_history_claimed: "Перенос истории",
    scan_started: "Запуск проверки", zap_report_imported: "Импорт ZAP",
    openvas_report_imported: "Импорт OpenVAS", openvas_report_received: "Получение отчёта OpenVAS", openvas_task_linked: "Привязка задания OpenVAS", report_downloaded: "Скачивание PDF",
    account_enabled: "Восстановление доступа", account_disabled: "Отключение аккаунта",
};

async function loadAdmin() {
    try {
        const [accounts, audit] = await Promise.all([
            accountApi(`/api/admin/users?page=${adminPage}`), accountApi("/api/admin/audit"),
        ]);
        if (!accounts.users.length && adminPage > 1) {
            adminPage--;
            await loadAdmin();
            return;
        }
        const userRows = accounts.users.map(user => {
            const row = document.createElement("tr");
            for (const value of [
                user.username, user.email || "—", user.role === "admin" ? "Администратор" : "Пользователь",
                user.is_active ? "Активен" : "Отключён", formatScanDate(user.created_at),
            ]) row.insertCell().textContent = value;
            const action = row.insertCell();
            if (user.role === "user") {
                const button = document.createElement("button");
                button.type = "button";
                button.className = "btn btn-sm btn-outline-secondary";
                button.textContent = user.is_active ? "Отключить" : "Включить";
                button.setAttribute("aria-label", `${button.textContent} аккаунт ${user.username}`);
                button.addEventListener("click", async () => {
                    if (user.is_active && !window.confirm(`Отключить аккаунт ${user.username} и завершить его сеансы?`)) return;
                    button.disabled = true;
                    try {
                        await accountApi(`/api/admin/users/${user.id}`, "PATCH", {is_active: !user.is_active});
                        await loadAdmin();
                    } catch (error) {
                        adminMessage.textContent = error.message;
                    } finally {
                        button.disabled = false;
                    }
                });
                action.append(button);
            }
            return row;
        });
        document.getElementById("adminUsers").replaceChildren(...userRows);
        document.getElementById("adminPage").textContent = `Страница ${adminPage}, аккаунтов ${accounts.total}`;
        document.getElementById("adminPrevious").disabled = adminPage === 1;
        document.getElementById("adminNext").disabled = adminPage * accounts.page_size >= accounts.total;
        const events = audit.events.map(event => {
            const row = document.createElement("tr");
            for (const value of [
                formatScanDate(event.created_at), AUDIT_LABELS[event.action] || event.action,
                event.actor || "—", event.target || event.scan_id || "—",
                event.outcome === "denied" ? "Отказ" : "Успешно",
            ]) row.insertCell().textContent = value;
            return row;
        });
        document.getElementById("adminAudit").replaceChildren(...events);
        const statuses = Object.entries(audit.scan_statuses).map(([key, count]) => `${STATE_LABELS[key] || key} — ${count}`);
        document.getElementById("adminScanCounts").textContent = statuses.length
            ? `Проверки по состояниям · ${statuses.join(" · ")}` : "Проверок пока нет.";
        adminMessage.textContent = "";
    } catch (error) {
        adminMessage.textContent = error.message;
    }
}

openAdmin.addEventListener("click", () => {
    adminPanel.hidden = !adminPanel.hidden;
    openAdmin.setAttribute("aria-expanded", String(!adminPanel.hidden));
    if (!adminPanel.hidden) void loadAdmin();
});
document.getElementById("reloadAdmin").addEventListener("click", loadAdmin);
document.getElementById("adminPrevious").addEventListener("click", () => {
    if (adminPage > 1) adminPage--;
    void loadAdmin();
});
document.getElementById("adminNext").addEventListener("click", () => {
    adminPage++;
    void loadAdmin();
});

const zapCheckbox = document.getElementById("chkDast");
const targetInput = document.getElementById("targetUrl");
const scanFormMessage = document.getElementById("scanFormMessage");

zapCheckbox.addEventListener("change", () => {
    targetInput.disabled = !zapCheckbox.checked;
    targetInput.required = zapCheckbox.checked;
});
zapCheckbox.dispatchEvent(new Event("change"));

async function loadZapAvailability() {
    try {
        const response = await fetch("/health", {cache: "no-store"});
        if (response.ok && (await response.json()).active_zap_enabled === true) {
            zapCheckbox.disabled = false;
            document.getElementById("zapImportMode").hidden = true;
        }
    } catch (error) {
        console.warn("Не удалось проверить доступность ZAP", error);
    }
}
void loadZapAvailability();

form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!account) return;

    scanFormMessage.textContent = "";
    const projectName = document.getElementById("projectName").value;
    const codeFileInput = document.getElementById("codeFile");
    const chkSast = document.getElementById("chkSast").checked;
    const chkSemgrep = document.getElementById("chkSemgrep").checked;
    const chkDast = document.getElementById("chkDast").checked;
    const chkMl = document.getElementById("chkMl").checked;
    const targetUrl = document.getElementById("targetUrl").value.trim();

    if (!chkSast && !chkSemgrep && !chkDast) {
        scanFormMessage.textContent = "Выберите Bandit, Semgrep или ZAP.";
        return;
    }
    if (!codeFileInput.files.length) {
        scanFormMessage.textContent = "Выберите ZIP или файл Python.";
        return;
    }
    if (chkDast && !targetUrl) {
        scanFormMessage.textContent = "Укажите адрес приложения для ZAP.";
        return;
    }

    const file = codeFileInput.files[0];

    const formData = new FormData();
    formData.append("project_name", projectName);
    formData.append("code_file", file);
    formData.append("analyze_sast", String(chkSast));
    formData.append("analyze_semgrep", String(chkSemgrep));
    formData.append("analyze_dast", String(chkDast));
    formData.append("analyze_ml", String(chkMl));
    if (chkDast) {
        formData.append("target_url", targetUrl);
    }

    try {
        startBtn.disabled = true;

        const resp = await fetch(`/api/scans/start?analyze_sast=${chkSast}&analyze_semgrep=${chkSemgrep}&analyze_dast=${chkDast}&analyze_ml=${chkMl}`, {
            method: "POST",
            body: formData,
        });

        if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            throw new Error(err.detail || `HTTP ${resp.status}`);
        }

        const data = await resp.json();
        trackScan(data.scan_id);
        void loadScanHistory();
    } catch (err) {
        console.error(err);
        scanFormMessage.textContent = "Не удалось запустить проверку. " + err.message;
    } finally {
        startBtn.disabled = false;
    }
});

function trackScan(scanId, openReview = false) {
    selectedScan?.controller.abort();
    selectedScan = {
        id: scanId, controller: new AbortController(), polling: false, reportId: "",
        area: "", reports: [], topics: new Map(),
        reviewOffset: 0, reviewPageSize: 15, reviewRequest: 0, openReview,
    };
    rememberSelection(scanId);
    updateSelectionInHistory();
    scanIdText.textContent = scanId;
    currentProjectName.textContent = "";
    statusDetails.textContent = "Получаем статус задания…";
    scanStatusText.textContent = STATE_LABELS.pending;
    scanStatusText.dataset.status = "pending";
    updateProgressByStatus("pending");
    statusCard.style.display = "block";
    summaryCard.style.display = "none";
    reportImportForms.forEach(importForm => {
        importForm.reset();
        importForm.querySelector("[role=status]").textContent = "";
    });
    clearTimeout(greenboneTimer);
    greenbonePending = false;
    greenboneTaskSelection.hidden = true;
    greenboneTask.replaceChildren();
    setGreenboneStatus(null);
    greenboneForm.reset();
    greenboneReport.replaceChildren();
    greenboneSelection.hidden = true;
    greenboneMessage.textContent = "";
    greenboneList.disabled = false;
    greenbonePull.disabled = false;
    findingList.replaceChildren();
    resetFindingReview(openReview);
    setReportTopic(null);
    downloadReportBtn.disabled = true;
    scanProgress.classList.add("progress-bar-striped", "progress-bar-animated");
    clearInterval(statusPollTimer);
    statusPollTimer = setInterval(pollScanStatus, 3000);
    void pollScanStatus();
}

function updateProgressByStatus(status) {
    let value = 0;
    if (status === "pending") value = 10;
    else if (status === "running") value = 50;
    else if (status === "completed" || status === "partial") value = 100;
    else if (status === "failed" || status === "interrupted") value = 100;

    scanProgress.style.width = `${value}%`;
    scanProgress.setAttribute("aria-valuenow", String(value));
}

async function pollScanStatus() {
    const selection = selectedScan;
    if (!selection || selection.polling) return;
    const {id, controller} = selection;
    selection.polling = true;

    try {
        const resp = await fetch(`/api/scans/${id}/status`, {signal: controller.signal});
        if (selection !== selectedScan) return;
        if (resp.status === 401) return goToSignIn();
        if (resp.status === 404) {
            clearInterval(statusPollTimer);
            selectedScan = null;
            rememberSelection(null);
            updateSelectionInHistory();
            scanStatusText.textContent = "Недоступно";
            scanProgress.classList.remove("progress-bar-striped", "progress-bar-animated");
            statusDetails.textContent = "Это задание недоступно в текущей сессии.";
            return;
        }
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const data = await resp.json();
        if (selection !== selectedScan) return;

        setGreenboneStatus(data.greenbone);
        const previous = scanStatusText.dataset.status;
        const status = data.status;
        currentProjectName.textContent = data.project_name ? `— ${data.project_name}` : "";
        scanStatusText.textContent = STATE_LABELS[status] || "Статус неизвестен";
        scanStatusText.dataset.status = status;
        updateProgressByStatus(status);
        if (status !== previous) void loadScanHistory();

        if (status === "completed" || status === "partial") {
            clearInterval(statusPollTimer);
            scanProgress.classList.remove("progress-bar-striped", "progress-bar-animated");
            statusDetails.textContent = status === "partial"
                ? "Одна из проверок не завершилась. Показаны частичные результаты."
                : "Проверка завершена.";
            const resultsLoaded = await loadVulnerabilities(id, controller.signal);
            if (resultsLoaded && selection === selectedScan) downloadReportBtn.disabled = false;
            return;
        }
        if (status === "failed" || status === "interrupted") {
            clearInterval(statusPollTimer);
            scanProgress.classList.remove("progress-bar-striped", "progress-bar-animated");
            statusDetails.textContent = status === "interrupted"
                ? "Проверка была прервана. Запустите её заново."
                : "Проверка завершилась с ошибкой.";
            return;
        }
        statusDetails.textContent = status === "pending"
            ? "Задание ожидает свободного места в очереди."
            : "Проверка выполняется.";
    } catch (err) {
        if (controller.signal.aborted) return;
        console.error(err);
        statusDetails.textContent = "Ошибка при получении статуса задания.";
    } finally {
        selection.polling = false;
    }
}

async function loadVulnerabilities(scanId, signal, updateReview = true) {
    try {
        const [findingsResponse, reportsResponse] = await Promise.all([
            fetch(`/api/scans/${scanId}/vulnerabilities`, {signal}),
            fetch(`/api/scans/${scanId}/scanner-reports`, {signal}),
        ]);
        if (findingsResponse.status === 401 || reportsResponse.status === 401) return goToSignIn();
        if (!findingsResponse.ok || !reportsResponse.ok) throw new Error("Не удалось получить результаты задания.");
        const [vulns, reports] = await Promise.all([findingsResponse.json(), reportsResponse.json()]);
        if (signal?.aborted) return false;

        const selection = selectedScan;
        if (selection?.id !== scanId) return false;
        selection.reports = reports;
        const reportsById = new Map(reports.map(report => [report.id, report]));
        const summary = {Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0};
        const scannerCounts = new Map();
        const rows = document.createDocumentFragment();

        for (const finding of vulns) {
            const report = reportsById.get(finding.scanner_report_id);
            const scanner = report?.scanner || SCANNER_BY_SOURCE[finding.source];
            const severity = (finding.severity || "").trim();
            const level = Object.hasOwn(summary, severity) ? severity : "Info";
            summary[level]++;
            scannerCounts.set(scanner, (scannerCounts.get(scanner) || 0) + 1);
            rows.append(buildFinding(finding, scanner, level, selection));
        }
        findingList.replaceChildren(rows);
        setReportTopic(comparedTopicFinding);

        sumCritical.textContent = summary.Critical;
        sumHigh.textContent = summary.High;
        sumMedium.textContent = summary.Medium;
        sumLow.textContent = summary.Low;
        sumInfo.textContent = summary.Info;

        showToolResults(reports, scannerCounts);
        updateFindingFilters();
        summaryCard.style.display = "block";
        if (updateReview) void loadFindingReview(selection);
        void refreshReviewNotifications();
        if (selection.openReview) {
            selection.openReview = false;
            reviewPanel.scrollIntoView({block: "start"});
            reviewPanel.querySelector("summary").focus({preventScroll: true});
        }
        return true;
    } catch (err) {
        if (!signal?.aborted) {
            console.error(err);
            statusDetails.textContent = "Не удалось загрузить замечания. Откройте задание из списка ещё раз.";
        }
        return false;
    }
}

function findingTextMarkup(heading, original, russian) {
    if (!original) return "";
    const translated = russian && russian !== original;
    return '<div class="finding-explanation"><h3>' + escapeHtml(heading) + '</h3>' +
        '<p class="finding-description">' + escapeHtml(russian || original) + '</p>' +
        (translated ? '<details class="finding-technical"><summary>Оригинальный текст</summary>' +
            '<p class="finding-description">' + escapeHtml(original) + '</p></details>' : '') +
        (!russian ? '<p class="muted">Показан оригинальный текст. Русский перевод пока не подготовлен.</p>' : '') +
        '</div>';
}

function buildFinding(finding, scanner, severity, selection) {
    const row = document.createElement("li");
    row.dataset.reportId = finding.scanner_report_id || "";
    row.dataset.area = SCANNER_AREAS[scanner] || "";
    const title = finding.scanner_title || finding.vuln_type || finding.scanner_rule_id || "Замечание";
    const source = SCANNER_NAMES[scanner] || finding.source || "Источник неизвестен";
    const resource = [finding.affected_file, finding.line_number].filter(value => value != null && value !== "").join(":");
    const location = [resource, finding.http_method, finding.parameter && "Параметр — " + finding.parameter]
        .filter(Boolean).join(" · ");
    const isOpenvas = scanner === "openvas";
    const category = finding.classification_method === "review_required" ? "Требуется ручная проверка"
        : finding.classification_method === "disabled"
            ? (isOpenvas ? "Категория ещё не присвоена" : "Классификация отключена")
            : finding.category;
    const score = finding.scanner_severity_score;
    const isOpenvasScore = isOpenvas && Number.isFinite(score) && score >= 0;
    const description = finding.description?.trim();
    const metadata = [
        ["Правило", finding.scanner_rule_id],
        ["CWE", finding.cwe_id],
        ["Классификация", CATEGORY_METHODS[finding.classification_method]],
        [isOpenvas ? "Код оценки OpenVAS" : "Оценка инструмента", isOpenvasScore ? null : score],
        ["Приоритет", finding.risk_score?.toFixed(1)],
        ["ID результата", finding.scanner_result_id],
    ].filter(([, value]) => value != null && value !== "");
    const detailsMarkup = metadata.length ? '<dl class="finding-meta">' + metadata.map(([label, value]) =>
        '<div><dt>' + label + '</dt><dd>' + escapeHtml(value) + '</dd></div>').join("") + '</dl>' : "";
    row.innerHTML =
        '<details class="finding"><summary class="finding-head">' +
            '<span class="finding-title"><strong>' + escapeHtml(title) + '</strong>' +
            '<small>' + escapeHtml(location || "Место не указано") + '</small></span>' +
            '<span class="badge finding-source">' + escapeHtml(source) + '</span>' +
            '<span class="badge severity-badge-' + severity + '">' + SEVERITY_LABELS[severity] + '</span>' +
            '<span class="finding-caret" aria-hidden="true"></span>' +
        '</summary><div class="finding-body">' +
            (description ? findingTextMarkup(
                isOpenvas ? "Что отметил OpenVAS" : "Описание", description, finding.description_ru,
            ) : isOpenvas ? '<p class="finding-description">В отчёте OpenVAS нет описания этого замечания.</p>' : '') +
            findingTextMarkup("Рекомендация", finding.recommendation_original, finding.recommendation_ru) +
            (isOpenvasScore ? '<p class="tool-message">Оценка серьёзности OpenVAS — ' +
                escapeHtml(score.toLocaleString("ru-RU", {maximumFractionDigits: 2})) + ' из 10</p>' : '') +
            (category ? '<p class="finding-category">' + escapeHtml(category) + '</p>' : '') +
            (isOpenvas && detailsMarkup ? '<details class="finding-technical"><summary>Технические сведения</summary>' +
                detailsMarkup + '</details>' : detailsMarkup) +
        '</div></details>';
    if (scanner === "bandit" && finding.source === "SAST" && finding.description) {
        row.querySelector(".finding-body").append(buildTopicPanel(finding.id, selection));
    }
    return row;
}

function showToolResults(reports, counts) {
    toolResults.replaceChildren(...Object.entries(SCANNER_NAMES).map(([scanner, name]) => {
        const item = document.createElement("li");
        const entries = reports.filter(report => report.scanner === scanner);
        const count = counts.get(scanner) || 0;
        const label = entries.some(report => report.origin === "generated") ? "Проверка завершена"
            : entries.some(report => report.origin === "imported") ? "Отчёт добавлен"
            : entries.length || count ? "Есть результаты"
            : "Результатов нет";
        item.innerHTML = '<strong>' + name + '</strong><span>' + label + '</span>';
        if (entries.length || count) {
            const total = document.createElement("small");
            total.textContent = "Замечаний — " + count;
            item.append(total);
        }
        return item;
    }));
}

function updateFindingFilters() {
    const selection = selectedScan;
    if (!selection) return;
    const reports = selection.reports.filter(report =>
        !selection.area || SCANNER_AREAS[report.scanner] === selection.area);
    scannerReport.replaceChildren(new Option("Все источники", ""), ...reports.map(report => {
        const name = SCANNER_NAMES[report.scanner] || report.scanner;
        const origin = REPORT_ORIGINS[report.origin] || report.origin;
        return new Option([name, origin, formatScanDate(report.created_at), report.finding_count].join(" · "), report.id);
    }));
    if (!reports.some(report => report.id === selection.reportId)) selection.reportId = "";
    scannerReport.value = selection.reportId;
    reportFilter.hidden = reports.length === 0;
    for (const button of findingFilters.querySelectorAll("button")) {
        button.setAttribute("aria-pressed", String(button.dataset.area === selection.area));
    }
    showReportFindings();
}

function showReportFindings() {
    const {area, reportId} = selectedScan;
    let visible = 0;
    for (const row of findingList.children) {
        row.hidden = Boolean((area && row.dataset.area !== area) || (reportId && row.dataset.reportId !== reportId));
        if (!row.hidden) visible++;
    }
    reportFilterMessage.textContent = visible ? "Показано замечаний — " + visible : "Для выбранного фильтра замечаний нет.";
}

findingFilters.addEventListener("click", event => {
    const button = event.target.closest("button[data-area]");
    if (!button || !selectedScan) return;
    selectedScan.area = button.dataset.area;
    updateFindingFilters();
});

scannerReport.addEventListener("change", () => {
    if (!selectedScan) return;
    selectedScan.reportId = scannerReport.value;
    showReportFindings();
});

function escapeHtml(str) {
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

async function importReport(event) {
    event.preventDefault();
    const importForm = event.currentTarget;
    const uploadButton = importForm.querySelector("button");
    const message = importForm.querySelector("[role=status]");
    const selection = selectedScan;
    const file = importForm.querySelector("input").files[0];
    if (!selection || !file) return;

    const upload = new FormData();
    upload.append("report_file", file);
    uploadButton.disabled = true;
    message.textContent = "Импортируем отчёт…";
    try {
        const response = await fetch(`/api/scans/${selection.id}/${importForm.dataset.reportEndpoint}`, {
            method: "POST", body: upload, signal: selection.controller.signal,
        });
        const result = await response.json().catch(() => ({}));
        if (selection !== selectedScan) return;
        if (!response.ok) {
            throw new Error(typeof result.detail === "string" ? result.detail : `HTTP ${response.status}`);
        }
        importForm.reset();
        message.textContent = `Добавлено замечаний — ${result.added}. Повторов пропущено — ${result.duplicates}.`;
        if (result.recommendations_updated) {
            message.textContent += ` Сохранено рекомендаций для прежних замечаний — ${result.recommendations_updated}.`;
        }
        await loadVulnerabilities(selection.id, selection.controller.signal);
    } catch (error) {
        if (selection === selectedScan) {
            message.textContent = `Ошибка импорта. ${error.message}`;
        }
    } finally {
        uploadButton.disabled = false;
    }
}

reportImportForms.forEach(importForm => importForm.addEventListener("submit", importReport));

function setGreenboneStatus(task) {
    greenboneTaskStatus.hidden = !task;
    greenboneResume.hidden = !task;
    if (!task) {
        greenboneTaskStatus.textContent = "";
        return;
    }
    const label = GREENBONE_STATES[task.status?.toLowerCase()] || task.status || "Статус неизвестен";
    greenboneTaskStatus.textContent = task.name + " · " + label +
        (task.report_received ? " · Результаты получены" : "");
}

async function greenboneApi(selection, route, fields = {}) {
    const data = new FormData();
    data.append("username", document.getElementById("greenboneUser").value);
    data.append("password", greenbonePassword.value);
    for (const [name, value] of Object.entries(fields)) data.append(name, value);
    const response = await fetch("/api/scans/" + selection.id + "/openvas/" + route, {
        method: "POST", body: data, signal: selection.controller.signal,
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof result.detail === "string" ? result.detail : "Ошибка соединения.");
    return result;
}

async function observeGreenbone(selection, route, fields) {
    if (!selection || selection !== selectedScan || greenbonePending || greenboneList.disabled || !greenbonePanel.open ||
        !greenbonePassword.value) return;
    greenbonePending = true;
    greenboneMessage.textContent = "Проверяем статус в Greenbone…";
    try {
        const data = await greenboneApi(selection, route, fields);
        if (selection !== selectedScan) return;
        greenboneMessage.textContent = "";
        if (route === "tasks") {
            greenboneTask.replaceChildren(...data.tasks.map(task => new Option(
                task.name + " · " + (GREENBONE_STATES[task.status.toLowerCase()] || task.status), task.id,
            )));
            greenboneTaskSelection.hidden = data.tasks.length === 0;
            if (!data.tasks.length) greenboneMessage.textContent = "У этой учётной записи нет заданий Greenbone.";
            return;
        }
        const task = data.task || data;
        setGreenboneStatus(task);
        greenboneTaskSelection.hidden = true;
        if (data.imported) {
            const updated = await loadVulnerabilities(selection.id, selection.controller.signal);
            if (selection !== selectedScan) return;
            greenboneMessage.textContent = "Результаты получены. Добавлено — " + data.imported.added + "." +
                (updated ? "" : " Обновите карточку, чтобы увидеть замечания.");
        }
        if (task.report_received) {
            greenbonePassword.value = "";
        } else if (GREENBONE_WAITING_STATES.has(task.status.toLowerCase()) && greenbonePanel.open) {
            greenboneTimer = setTimeout(() => void observeGreenbone(selection, "sync"), route === "link-task" ? 0 : 20000);
        }
    } catch (error) {
        if (selection === selectedScan) {
            greenboneMessage.textContent = error.message;
            greenbonePassword.value = "";
        }
    } finally {
        if (selection === selectedScan) greenbonePending = false;
    }
}

greenboneTasks.addEventListener("click", () => {
    if (greenboneForm.reportValidity()) void observeGreenbone(selectedScan, "tasks");
});
greenboneLink.addEventListener("click", () => {
    if (!greenboneTask.value || !greenboneForm.reportValidity()) return;
    clearTimeout(greenboneTimer);
    void observeGreenbone(selectedScan, "link-task", {task_id: greenboneTask.value});
});
greenboneResume.addEventListener("click", () => {
    if (!greenboneForm.reportValidity()) return;
    clearTimeout(greenboneTimer);
    void observeGreenbone(selectedScan, "sync");
});

async function requestGreenbone(path, reportId) {
    const selection = selectedScan;
    if (!selection || greenbonePending || !greenboneForm.reportValidity()) return;
    clearTimeout(greenboneTimer);
    greenboneList.disabled = true;
    greenbonePull.disabled = true;
    greenboneSelection.hidden = true;
    greenboneMessage.textContent = "Получаем данные из локального Greenbone…";
    try {
        const data = await greenboneApi(selection, path, reportId ? {report_id: reportId} : {});
        if (selection !== selectedScan) return;
        if (reportId) {
            greenbonePassword.value = "";
            greenboneReport.replaceChildren();
            const updated = await loadVulnerabilities(selection.id, selection.controller.signal);
            if (selection === selectedScan) {
                greenboneMessage.textContent = "Добавлено — " + data.added + ". Повторов — " + data.duplicates +
                    (updated ? "." : ". Обновите карточку, чтобы увидеть замечания.");
            }
        } else {
            const reports = data.reports || [];
            greenboneReport.replaceChildren(...reports.map(report => new Option(
                report.finished_at ? report.name + " · " + report.finished_at : report.name, report.id,
            )));
            greenboneSelection.hidden = reports.length === 0;
            greenboneMessage.textContent = reports.length ? "" : "Этой учётной записи пока недоступны завершённые отчёты.";
            if (!reports.length) greenbonePassword.value = "";
        }
    } catch (error) {
        if (selection === selectedScan) {
            greenbonePassword.value = "";
            greenboneReport.replaceChildren();
            greenboneMessage.textContent = error.message;
        }
    } finally {
        if (selection === selectedScan) {
            greenboneList.disabled = false;
            greenbonePull.disabled = false;
        }
    }
}

greenboneForm.addEventListener("submit", event => {
    event.preventDefault();
    void requestGreenbone("reports");
});
greenbonePull.addEventListener("click", () => {
    if (greenboneReport.value) void requestGreenbone("pull-report", greenboneReport.value);
});
greenbonePanel.addEventListener("toggle", event => {
    if (!event.currentTarget.open) {
        clearTimeout(greenboneTimer);
        greenboneTaskSelection.hidden = true;
        greenbonePassword.value = "";
        greenboneSelection.hidden = true;
        greenboneReport.replaceChildren();
    }
});

function buildTopicPanel(finding, scan) {
    const panel = document.createElement("div");
    panel.className = "finding-topic stack";
    panel.innerHTML = '<div><h3>Тема замечания</h3></div>' +
        '<p class="tool-message" role="status"></p>' +
        '<button type="button" class="btn btn-outline-primary btn-sm">Определить тему</button>' +
        '<button type="button" class="btn btn-outline-secondary btn-sm" aria-pressed="false" hidden>Добавить подсказку в PDF</button>';
    const [requestButton, includeButton] = panel.querySelectorAll("button");
    const message = panel.querySelector("[role=status]");
    includeButton.dataset.includeTopic = finding;
    includeButton.addEventListener("click", () => setReportTopic(comparedTopicFinding === finding ? null : finding));
    const show = result => {
        includeButton.hidden = !renderTopicSuggestion(result, message);
        requestButton.hidden = true;
    };
    if (scan.topics.has(finding)) show(scan.topics.get(finding));
    requestButton.addEventListener("click", async () => {
        requestButton.disabled = true;
        message.textContent = "Подбираем тему…";
        try {
            const url = "/api/scans/" + scan.id + "/vulnerabilities/" + finding + "/topic-suggestion?compare=true";
            const response = await fetch(url, {signal: scan.controller.signal});
            if (!response.ok) throw new Error("HTTP " + response.status);
            const result = await response.json();
            if (scan !== selectedScan) return;
            scan.topics.set(finding, result);
            show(result);
        } catch (error) {
            if (scan === selectedScan) message.textContent = "Модель сейчас недоступна.";
        } finally {
            requestButton.disabled = false;
        }
    });
    return panel;
}

function renderTopicSuggestion(result, message) {
    const formatScore = score => score.toLocaleString("ru-RU", {maximumFractionDigits: 4});
    const primary = document.createElement("p");
    primary.className = "mb-1";
    const modelName = result.minilm.decision === "unavailable" ? "tfidf" : "minilm";
    const primaryResult = result[modelName];
    const primaryLabel = modelName === "minilm" ? "MiniLM" : "TF-IDF";
    if (primaryResult.decision === "suggest") {
        primary.textContent = `Предложенная тема — ${primaryResult.suggested_topic} (${primaryLabel}).`;
    } else if (primaryResult.decision === "review") {
        primary.textContent = `${primaryLabel} не смогла уверенно определить тему. Её можно уточнить вручную.`;
    } else {
        primary.textContent = "Обе модели сейчас недоступны.";
    }
    const comparison = document.createElement("details");
    const caption = document.createElement("summary");
    caption.textContent = "Оценки моделей";
    comparison.append(caption);
    for (const [key, label] of [["minilm", "MiniLM"], ["tfidf", "TF-IDF"]]) {
        const message = document.createElement("p");
        message.className = "mb-1";
        const model = result[key];
        if (model.decision === "unavailable") {
            message.textContent = `${label} — модель недоступна.`;
        } else {
            const status = model.decision === "suggest" ? "Подсказка" : "Ручная проверка";
            const candidate = model.suggested_topic ? ` · ${model.suggested_topic}` : "";
            const similarity = formatScore(model.cosine_similarity);
            const threshold = formatScore(model.review_threshold);
            message.textContent = `${label} — ${status}${candidate}. Сходство ${similarity}, порог ${threshold}.`;
        }
        comparison.append(message);
    }
    message.replaceChildren(primary, comparison);
    return primaryResult.decision !== "unavailable";
}

downloadReportBtn.addEventListener("click", () => {
    if (!selectedScan) return;
    const url = new URL(`/api/scans/${selectedScan.id}/report`, window.location.origin);
    if (comparedTopicFinding) {
        url.searchParams.set("topic_finding_id", comparedTopicFinding);
    }
    window.open(url, "_blank");
});


async function openDashboard() {
    try {
        if (!await showAccount()) return;
        let previousScanId;
        try {
            previousScanId = sessionStorage.getItem(ACTIVE_SCAN_KEY);
        } catch {
            // История доступна и без хранилища вкладки.
        }
        if (previousScanId) trackScan(previousScanId);
        await loadScanHistory();
        void refreshReviewNotifications();
        clearInterval(reviewNotificationTimer);
        reviewNotificationTimer = setInterval(refreshReviewNotifications, 30000);
    } catch (error) {
        dashboardMessage.textContent = `Не удалось проверить вход. ${error.message}`;
    }
}

const reviewPanel = document.getElementById("findingReview");
const reviewHeading = document.getElementById("reviewHeading");
const reviewModel = document.getElementById("reviewModel");
const reviewMessage = document.getElementById("reviewMessage");
const reviewGroups = document.getElementById("reviewGroups");
const reviewAll = document.getElementById("reviewAll");
const reviewCategories = document.getElementById("reviewCategories");
const reviewPagination = document.getElementById("reviewPagination");
const reviewPrevious = document.getElementById("reviewPrevious");
const reviewNext = document.getElementById("reviewNext");
const reviewPage = document.getElementById("reviewPage");
const reviewNotifications = document.getElementById("reviewNotifications");
const reviewNoticeSummary = document.getElementById("reviewNoticeSummary");
const reviewNoticeList = document.getElementById("reviewNoticeList");
let reviewNotificationTimer;
let noticeRequest = 0;
let lastNotices = "";

function resetFindingReview(open) {
    reviewPanel.open = open;
    reviewHeading.textContent = "Разметка замечаний";
    reviewAll.checked = false;
    reviewGroups.replaceChildren();
    reviewCategories.replaceChildren();
    reviewMessage.textContent = "";
    reviewModel.textContent = "";
    reviewPagination.hidden = true;
}

async function refreshReviewNotifications() {
    if (dashboard.hidden) return;
    const request = ++noticeRequest;
    try {
        const response = await fetch("/api/finding-review/notifications");
        if (request !== noticeRequest || dashboard.hidden) return;
        if (response.status === 401) return goToSignIn();
        if (!response.ok) return;
        const notices = await response.json();
        if (request !== noticeRequest || dashboard.hidden) return;
        const snapshot = JSON.stringify(notices);
        if (snapshot === lastNotices) return;
        lastNotices = snapshot;
        reviewNotifications.hidden = notices.length === 0;
        const total = notices.reduce((count, item) => count + item.count, 0);
        reviewNoticeSummary.textContent = "Групп для проверки — " + total;
        reviewNoticeList.replaceChildren(...notices.map(item => {
            const row = document.createElement("li");
            const button = document.createElement("button");
            button.type = "button";
            button.className = "btn btn-sm btn-outline-primary";
            button.textContent = item.project_name + " · " + item.count;
            button.addEventListener("click", () => trackScan(item.scan_id, true));
            row.append(button);
            return row;
        }));
    } catch (error) {
        console.error(error);
    }
}

async function loadFindingReview(selection, message = "") {
    if (selection !== selectedScan) return;
    const request = ++selection.reviewRequest;
    const params = new URLSearchParams({
        view: reviewAll.checked ? "all" : "pending",
        offset: String(selection.reviewOffset),
    });
    try {
        const response = await fetch(`/api/scans/${selection.id}/finding-review?${params}`, {signal: selection.controller.signal});
        if (selection !== selectedScan || request !== selection.reviewRequest) return;
        if (response.status === 401) return goToSignIn();
        if (!response.ok) throw new Error("Не удалось загрузить группы.");
        const data = await response.json();
        if (selection !== selectedScan || request !== selection.reviewRequest) return;
        if (selection.reviewOffset > 0 && !data.groups.length) {
            selection.reviewOffset = Math.max(0, selection.reviewOffset - data.page_size);
            return loadFindingReview(selection, message);
        }
        selection.reviewPageSize = data.page_size;
        reviewHeading.textContent = "Разметка замечаний" + (data.pending ? " · к проверке — " + data.pending : "");
        const model = data.model;
        reviewModel.textContent = model.version
            ? `Модель v${model.version} · размечено групп — ${model.label_count}` +
              (model.ready ? "" : ". Для подсказок нужны две разные темы по два примера.")
            : "Подсказки появятся после разметки двух разных тем по два примера.";
        if (data.pending) {
            reviewModel.textContent += ` · с подсказкой — ${data.pending_with_suggestion} · без подсказки — ${data.pending_without_suggestion}`;
        }
        const comparison = data.saved_comparison;
        if (comparison?.deployed_variant) {
            const currentVersion = comparison.deployed_variant.split("_", 1)[0];
            const previousVersion = `v${Number(currentVersion.slice(1)) - 1}`;
            const active = comparison.holdout[comparison.deployed_variant];
            reviewModel.append(
                document.createElement("br"),
                `Новые проекты вне обучения · без подсказки из ${comparison.holdout_size} групп — ` +
                `${previousVersion}: ${comparison.holdout[previousVersion].review}, ${currentVersion}: ${active.review}. ` +
                `Ошибочных подсказок ${currentVersion}: ${active.incorrect}.`
            );
            if (comparison.native_observation_count) {
                reviewModel.append(document.createElement("br"),
                    `Новые правила Semgrep дали ${comparison.native_observation_count} информационных наблюдений на проверенных исходниках.`);
            }
            if (comparison.zap_alert_count) {
                reviewModel.append(document.createElement("br"),
                    `Пассивный ZAP · мест в отчёте с записанным HTTP-трафиком — ${comparison.zap_alert_count}.`);
            }
        } else if (comparison?.holdout.v7) {
            const tested = comparison.tested_threshold.toLocaleString("ru-RU");
            const active = comparison.active_threshold.toLocaleString("ru-RU");
            reviewModel.append(
                document.createElement("br"),
                `Без подсказки из ${comparison.holdout_size} групп — v6: ${comparison.holdout.v6.review}, ` +
                `v7 при пороге ${active}: ${comparison.holdout[active === tested ? "v7" : "v7_default"].review}.`,
                document.createElement("br"),
                `Проверка отдельного порога прав доступа ${tested} — ` +
                `без подсказки: ${comparison.holdout.v7.review}, ошибок: ${comparison.holdout.v7.incorrect}.`
            );
        } else if (comparison?.holdout.v6) {
            reviewModel.append(
                document.createElement("br"),
                `Новые проекты вне обучения · без подсказки из ${comparison.holdout_size} групп — ` +
                `v5: ${comparison.holdout.v5.review}, v6: ${comparison.holdout.v6.review}.`
            );
        } else if (comparison) {
            reviewModel.append(
                document.createElement("br"),
                `Эксперимент, без подсказки: новые семейства — v4 ${comparison.holdout.v4.review}, v5 ${comparison.holdout.v5.review}. ` +
                `Прежний контроль cookie и путей — v4 ${comparison.cookie_path.v4.review}, v5 ${comparison.cookie_path.v5.review}.`
            );
        }
        reviewMessage.textContent = message || (data.groups.length ? "" : "В этом списке групп нет.");
        reviewCategories.replaceChildren(...data.categories.map(category => new Option(category)));
        reviewGroups.replaceChildren(...data.groups.map(group => buildReviewGroup(group, selection)));
        reviewPrevious.disabled = data.offset === 0;
        reviewNext.disabled = data.offset + data.page_size >= data.total;
        reviewPagination.hidden = reviewPrevious.disabled && reviewNext.disabled;
        reviewPage.textContent = `${data.offset + 1}–${data.offset + data.groups.length} из ${data.total}`;
    } catch (error) {
        if (selection === selectedScan && request === selection.reviewRequest && !selection.controller.signal.aborted) {
            reviewMessage.textContent = error.message;
        }
    }
}

function buildReviewGroup(group, selection) {
    const row = document.createElement("li");
    const details = document.createElement("details");
    details.className = "finding review-group";
    const title = document.createElement("summary");
    title.textContent = [
        SCANNER_NAMES[SCANNER_BY_SOURCE[group.source]], group.rule, group.title,
        `мест обнаружения — ${group.count}`,
    ].filter(Boolean).join(" · ");
    const examples = document.createElement("ul");
    for (const example of group.examples) {
        const item = document.createElement("li");
        const location = [example.location, example.line].filter(Boolean).join(":");
        item.textContent = [location, example.description].filter(Boolean).join(" — ") || "Место не указано";
        item.className = "finding-description";
        examples.append(item);
    }
    const form = document.createElement("form");
    form.className = "stack";
    const label = document.createElement("label");
    label.className = "field";
    label.textContent = "Категория группы";
    const input = document.createElement("input");
    input.required = true;
    input.maxLength = 120;
    input.setAttribute("list", "reviewCategories");
    input.value = group.confirmed_category || group.suggestion?.category || (group.categories.length === 1 ? group.categories[0] : "");
    label.append(input);
    const save = document.createElement("button");
    save.type = "submit";
    save.className = "btn btn-primary";
    save.textContent = group.confirmed_category ? "Сохранить исправление" : "Подтвердить категорию";
    const status = document.createElement("p");
    status.className = "muted";
    status.setAttribute("role", "status");
    if (group.confirmed_category) status.textContent = "Подтверждено вручную";
    else if (group.suggestion) status.textContent = "Подсказка модели: " + group.suggestion.category;
    else if (group.pending) status.textContent = "Модель пока не предложила тему. Выбери подходящую категорию или введи новую.";
    form.append(label, status, save);
    form.addEventListener("submit", async event => {
        event.preventDefault();
        if (selection !== selectedScan) return;
        const category = input.value.trim();
        if (!category) {
            status.textContent = "Введите название категории.";
            return;
        }
        save.disabled = true;
        try {
            const response = await fetch(`/api/scans/${selection.id}/finding-review/${group.key}`, {
                method: "PUT", signal: selection.controller.signal,
                headers: {"Content-Type": "application/json"}, body: JSON.stringify({category}),
            });
            if (response.status === 401) return goToSignIn();
            if (!response.ok) throw new Error("Не удалось сохранить разметку.");
            if (selection === selectedScan) {
                await loadVulnerabilities(selection.id, selection.controller.signal, false);
                await loadFindingReview(selection, "Категория сохранена. Разметка учтена в модели.");
                if (selection === selectedScan) reviewMessage.focus({preventScroll: true});
            }
        } catch (error) {
            if (!selection.controller.signal.aborted) status.textContent = error.message;
        } finally {
            save.disabled = false;
        }
    });
    details.append(title, examples, form);
    row.append(details);
    return row;
}

reviewAll.addEventListener("change", () => {
    if (!selectedScan) return;
    selectedScan.reviewOffset = 0;
    void loadFindingReview(selectedScan);
});
for (const [button, direction] of [[reviewPrevious, -1], [reviewNext, 1]]) {
    button.addEventListener("click", () => {
        if (!selectedScan) return;
        selectedScan.reviewOffset += direction * selectedScan.reviewPageSize;
        void loadFindingReview(selectedScan);
    });
}

void openDashboard();
window.addEventListener("pageshow", event => {
    if (event.persisted) {
        dashboard.hidden = true;
        void openDashboard();
    }
});
