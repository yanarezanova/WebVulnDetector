const accountForm = document.getElementById("accountForm");
const loginMode = document.getElementById("loginMode");
const registerMode = document.getElementById("registerMode");
const accountUsername = document.getElementById("accountUsername");
const accountEmail = document.getElementById("accountEmail");
const accountPassword = document.getElementById("accountPassword");
const accountSubmit = document.getElementById("accountSubmit");
const accountMessage = document.getElementById("accountMessage");
let registering = false;

function showMode(isRegistration) {
    registering = isRegistration;
    loginMode.setAttribute("aria-pressed", String(!registering));
    registerMode.setAttribute("aria-pressed", String(registering));
    document.getElementById("accountHeading").textContent = registering ? "Создание аккаунта" : "Вход";
    document.getElementById("accountHelp").textContent = registering
        ? "Учётная запись сохраняет историю проверок."
        : "Войдите, чтобы открыть свою историю и запустить проверку.";
    document.getElementById("accountUsernameLabel").textContent = registering ? "Логин" : "Логин или email";
    document.getElementById("accountEmailField").hidden = !registering;
    document.getElementById("passwordHelp").hidden = !registering;
    accountUsername.maxLength = registering ? 64 : 254;
    accountEmail.disabled = !registering;
    accountEmail.required = registering;
    accountPassword.value = "";
    accountPassword.minLength = registering ? 12 : 0;
    accountPassword.autocomplete = registering ? "new-password" : "current-password";
    accountSubmit.textContent = registering ? "Создать аккаунт" : "Войти";
    accountMessage.textContent = "";
}

loginMode.addEventListener("click", () => { if (registering) showMode(false); });
registerMode.addEventListener("click", () => { if (!registering) showMode(true); });

accountForm.addEventListener("submit", async event => {
    event.preventDefault();
    const data = {username: accountUsername.value, password: accountPassword.value};
    if (registering) data.email = accountEmail.value;
    accountSubmit.disabled = loginMode.disabled = registerMode.disabled = true;
    accountMessage.textContent = "";
    try {
        const response = await fetch(registering ? "/api/auth/register" : "/api/auth/login", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify(data),
        });
        if (!response.ok) {
            const error = await response.json().catch(() => ({}));
            throw new Error(typeof error.detail === "string" ? error.detail : "Проверьте заполнение формы.");
        }
        accountPassword.value = "";
        window.location.replace("/");
    } catch (error) {
        accountMessage.textContent = error.message;
    } finally {
        accountSubmit.disabled = loginMode.disabled = registerMode.disabled = false;
    }
});

void fetch("/api/auth/me").then(response => {
    if (response.ok) window.location.replace("/");
}).catch(() => {});
