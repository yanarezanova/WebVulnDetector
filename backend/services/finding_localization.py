"""Reviewed Russian text for known finding templates. Originals remain authoritative."""

import re

# Match the original text as well as the source/rule; some rules have several messages.
TRANSLATIONS = {
    "SAST": {
        "Possible hardcoded password: [redacted]": "В коде может быть задан пароль напрямую. Значение скрыто в отчёте.",
        "Pickle and modules that wrap it can be unsafe when used to deserialize untrusted data, possible security issue.": "Десериализация недоверенных данных с помощью pickle или его обёрток может быть небезопасна.",
        "Standard pseudo-random generators are not suitable for security/cryptographic purposes.": "Стандартные генераторы псевдослучайных чисел не подходят для задач безопасности и криптографии.",
        "Consider possible security implications associated with pickle module.": "Проверьте, как используется модуль pickle, и откуда поступают данные для десериализации.",
        "Consider possible security implications associated with the subprocess module.": "Проверьте безопасность запуска внешних процессов через модуль subprocess.",
        "Use of unsafe yaml load. Allows instantiation of arbitrary objects. Consider yaml.safe_load().": "Используется небезопасная загрузка YAML, допускающая создание произвольных объектов. Рассмотрите переход на yaml.safe_load().",
        "subprocess call with shell=True identified, security issue.": "Внешний процесс запускается через командную оболочку с параметром shell=True. Проверьте безопасность этого вызова.",
        "Possible SQL injection vector through string-based query construction.": "SQL-запрос формируется из строки. Это может создать риск SQL-инъекции.",
    },
    "DAST": {
        "A cookie has been set without the HttpOnly flag, which means that the cookie can be accessed by JavaScript. If a malicious script can be run on this page then the cookie will be accessible and can be transmitted to another site. If this is a session cookie then session hijacking may be possible.": "Cookie установлена без флага HttpOnly, поэтому её может прочитать JavaScript. Если на странице выполнится вредоносный сценарий, он сможет передать cookie на другой сайт. Для сессионной cookie это создаёт риск перехвата сеанса.",
        "Ensure that the HttpOnly flag is set for all cookies.": "Убедитесь, что для всех cookie установлен флаг HttpOnly.",
        "Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.": "Политика безопасности контента (CSP) помогает обнаруживать и сдерживать XSS и другие атаки с внедрением данных. С помощью HTTP-заголовков владелец сайта указывает браузеру разрешённые источники JavaScript, CSS, фреймов, шрифтов, изображений и других встраиваемых ресурсов.",
        "Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.": "Настройте веб-сервер, сервер приложения или балансировщик, чтобы он отправлял HTTP-заголовок Content-Security-Policy.",
    },
}

BANDIT_XML = re.compile(
    r"Using ([a-zA-Z_.]+) to parse untrusted XML data is known to be vulnerable to XML attacks\. "
    r"Replace \1 with (?:its defusedxml equivalent function or make sure defusedxml\.defuse_stdlib\(\) is called|"
    r"the equivalent defusedxml package, or make sure defusedxml\.defuse_stdlib\(\) is called\.)"
)
CYRILLIC_WORD = re.compile(r"[А-Яа-яЁё]{2,}")


def russian_text(source, original):
    if not original:
        return None
    if len(CYRILLIC_WORD.findall(original)) >= 3:
        return original
    normalized = " ".join(original.split())
    translation = TRANSLATIONS.get(source, {}).get(normalized)
    if translation:
        return translation
    if source == "SAST" and (match := BANDIT_XML.fullmatch(normalized)):
        return (
            f"Разбор недоверенного XML через {match[1]} может быть уязвим. "
            "Используйте аналог из defusedxml или убедитесь, что вызывается defusedxml.defuse_stdlib()."
        )
    return None


def finding_text(finding):
    solution = finding.zap_detail.solution if finding.source == "DAST" and finding.zap_detail else None
    original_recommendation = solution or finding.remediation
    return {
        "description_ru": russian_text(finding.source, finding.description),
        "recommendation_ru": russian_text(finding.source, original_recommendation),
        "recommendation_original": original_recommendation,
    }
