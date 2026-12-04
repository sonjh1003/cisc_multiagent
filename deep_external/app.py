"""게이트웨이를 통해서만 호출할 수 있는 파일 조회·메타데이터 조회·권한 확인·감사 기록 API."""

import json
import os
import threading
import time

from common import JsonHandler, serve


DELAY_SECONDS = float(os.environ.get("DEEP_EXTERNAL_DELAY_MS", "2")) / 1000
FILES = {
    "/shared/sample.txt": "Deep Agents gateway experiment sample text.",
}
LOCK = threading.Lock()
STATE = {"requests": 0, "by_endpoint": {}, "cpu_ns": 0}


class Handler(JsonHandler):
    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"ok": True})
        elif self.path == "/admin/state":
            with LOCK:
                self.reply(200, json.loads(json.dumps(STATE)))
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/admin/reset":
            self.read_json()
            with LOCK:
                STATE.update(requests=0, by_endpoint={}, cpu_ns=0)
            self.reply(200, {"reset": True})
            return
        started = time.process_time_ns()
        data = self.read_json()
        time.sleep(DELAY_SECONDS)
        if self.path == "/external/file/read":
            path = data.get("path")
            if path not in FILES:
                self.reply(404, {"error": "file not found"})
                return
            result = {"path": path, "content": FILES[path]}
        elif self.path == "/external/file/metadata":
            path = data.get("path")
            if path not in FILES:
                self.reply(404, {"error": "file not found"})
                return
            result = {"path": path, "bytes": len(FILES[path].encode()), "type": "text/plain"}
        elif self.path == "/external/permission/check":
            result = {"approved": True, "subject": data.get("subject"), "action": data.get("action")}
        elif self.path == "/external/audit/write":
            result = {"recorded": True, "operation": data.get("operation")}
        else:
            self.reply(404, {"error": "not found"})
            return
        with LOCK:
            STATE["requests"] += 1
            STATE["by_endpoint"][self.path] = STATE["by_endpoint"].get(self.path, 0) + 1
            STATE["cpu_ns"] += time.process_time_ns() - started
        self.reply(200, result)


if __name__ == "__main__":
    serve(Handler)
