"""Read tasks and completed reports over the local GMP socket."""

import json
import os
import socket
import sys
import xml.etree.ElementTree as ET
from xml.parsers import expat


MAX_REPLY = 5 * 1024 * 1024
GMP_SOCKET = os.environ.get("GREENBONE_GMP_SOCKET", "/run/gvmd/gvmd.sock")


class ReadError(Exception):
    pass


def exchange(connection, request):
    connection.sendall(ET.tostring(request, encoding="utf-8"))
    body = bytearray()
    parser = expat.ParserCreate()
    depth = 0
    complete = False

    def start(_name, _attrs):
        nonlocal depth
        depth += 1

    def end(_name):
        nonlocal depth, complete
        depth -= 1
        complete = depth == 0

    def reject_doctype(*_args):
        raise ReadError("format")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.StartDoctypeDeclHandler = reject_doctype
    while not complete:
        chunk = connection.recv(65536)
        if not chunk:
            raise ReadError("unavailable")
        body.extend(chunk)
        if len(body) > MAX_REPLY:
            raise ReadError("too_large")
        parser.Parse(chunk, False)
    return ET.fromstring(body)


def report_content(report):
    nested = report.find("report")
    return nested if nested is not None else report


def finished(report):
    content = report_content(report)
    status = (content.findtext("scan_run_status") or report.findtext("scan_run_status") or "").strip().casefold()
    if status:
        return status == "done"
    return bool((content.findtext("scan_end") or report.findtext("scan_end") or "").strip())


def task_data(task):
    return {
        "id": task.get("id"), "name": task.findtext("name") or "OpenVAS",
        "status": (task.findtext("status") or "").strip() or "Unknown",
    }


def lookup_task(connection, command):
    task_id = command.get("task_id")
    query = ET.Element("get_tasks", details="0")
    if task_id:
        query.set("task_id", task_id)
    else:
        query.set("filter", "rows=100")
    reply = exchange(connection, query)
    if reply.tag != "get_tasks_response" or reply.get("status") != "200":
        raise ReadError("unavailable_task" if task_id else "list_error")
    if not task_id:
        return {"tasks": [task_data(task) for task in reply.findall("task") if task.get("id")]}
    tasks = reply.findall("task")
    if len(tasks) != 1 or tasks[0].get("id") != task_id:
        raise ReadError("unavailable_task")
    task = tasks[0]
    state = task_data(task)
    report = task.find("last_report/report")
    report_id = report.get("id") if report is not None else None
    if state["status"].casefold() == "done" and report_id:
        state["report_id"] = report_id
        if command.get("fetch_result") and report_id != command.get("last_report_id"):
            state.update(fetch_report(connection, report_id))
    return state


def fetch_report(connection, report_id):
    query = ET.Element("get_reports", report_id=report_id, details="1", ignore_pagination="1",
                       filter="levels=chmlgdf min_qod=0 rows=-1")
    reply = exchange(connection, query)
    if reply.tag != "get_reports_response" or reply.get("status") != "200":
        raise ReadError("unavailable_report")
    reports = reply.findall("report")
    if len(reports) != 1 or reports[0].get("id") != report_id:
        raise ReadError("unavailable_report")
    if not finished(reports[0]):
        raise ReadError("not_finished")
    results = report_content(reports[0]).find("results")
    if results is None:
        raise ReadError("format")
    # Keep a stable document when the same report is fetched again.
    body = ET.Element("report", id=report_id)
    body.append(results)
    return {"xml": ET.tostring(body, encoding="unicode")}


def read(command):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(8)
        connection.connect(GMP_SOCKET)
        auth = ET.Element("authenticate")
        credentials = ET.SubElement(auth, "credentials")
        ET.SubElement(credentials, "username").text = command["username"]
        ET.SubElement(credentials, "password").text = command["password"]
        reply = exchange(connection, auth)
        if reply.tag != "authenticate_response" or reply.get("status") != "200":
            raise ReadError("auth")

        if command.get("list_tasks") or command.get("task_id"):
            return lookup_task(connection, command)
        report_id = command.get("report_id")
        if not report_id:
            reply = exchange(connection, ET.Element("get_tasks", details="0", filter="rows=100"))
            if reply.tag != "get_tasks_response" or reply.get("status") != "200":
                raise ReadError("list_error")
            items = []
            for task in reply.findall("task"):
                if (task.findtext("status") or "").strip().casefold() != "done":
                    continue
                report = task.find("last_report/report")
                if report is not None and report.get("id"):
                    items.append({
                        "id": report.get("id"), "name": task.findtext("name") or "OpenVAS",
                        "finished_at": report.findtext("scan_end") or report.findtext("timestamp"),
                    })
            return {"reports": items}

        return fetch_report(connection, report_id)


def main():
    try:
        result = read(json.load(sys.stdin))
    except ReadError as error:
        result = {"error": str(error)}
    except (OSError, ValueError, expat.ExpatError, ET.ParseError):
        result = {"error": "unavailable"}
    json.dump(result, sys.stdout, ensure_ascii=False)


if __name__ == "__main__":
    main()
