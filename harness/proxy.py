"""호스트에서 실행한 벤치마크의 요청을 지정된 에이전트 앱으로 전달하는 실험용 HTTP 프록시."""

import json
import os
import urllib.error
import urllib.request

from common import JsonHandler, serve

TARGET = os.environ["TARGET_URL"].rstrip("/")


class Handler(JsonHandler):
    def forward(self):
        size = int(self.headers.get("Content-Length", "0"))
        if size > 65536:
            self.reply(413, {"error": "body too large"})
            return
        data = self.rfile.read(size) if size else None
        request = urllib.request.Request(
            TARGET + self.path,
            data=data,
            method=self.command,
            headers={"Content-Type": self.headers.get("Content-Type", "application/json")},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = response.read()
                status = response.status
        except urllib.error.HTTPError as error:
            payload = error.read()
            status = error.code
        try:
            body = json.loads(payload)
        except (json.JSONDecodeError, UnicodeDecodeError):
            body = {"raw": payload.decode("utf-8", "replace")}
        self.reply(status, body)

    do_GET = forward
    do_POST = forward


if __name__ == "__main__":
    serve(Handler)
