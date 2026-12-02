"""Step 8: a small local web UI. Run with:  flask --app app run"""
import threading

from flask import Flask, jsonify, render_template, request

from analyzer.blacklist import Allowlist, Blacklist
from analyzer.engine import analyze
from analyzer.normalizer import InvalidURLError

MAX_URL_LENGTH = 2048


def create_app(blacklist=None, allowlist=None, use_lists=True) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024      # reject huge request bodies

    if use_lists and blacklist is None and allowlist is None:
        blacklist = Blacklist()
        blacklist.load_custom_file()
        allowlist = Allowlist.load_default()

    lock = threading.Lock()    # one shared SQLite connection -> one analysis at a time

    def run_analysis(url: str):
        """Return (report, error_message); exactly one of them is None."""
        if not url:
            return None, "Please enter a URL."
        if len(url) > MAX_URL_LENGTH:
            return None, f"URL is too long (max {MAX_URL_LENGTH} characters)."
        try:
            with lock:
                return analyze(url, blacklist=blacklist, allowlist=allowlist), None
        except InvalidURLError as e:
            return None, str(e)

    @app.route("/", methods=["GET", "POST"])
    def index():
        url, report, error = "", None, None
        if request.method == "POST":
            url = request.form.get("url", "").strip()
            report, error = run_analysis(url)
        return render_template("index.html", url=url, report=report, error=error)

    @app.post("/api/analyze")
    def api_analyze():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error='Send JSON like {"url": "http://example.com"}'), 400
        report, error = run_analysis(str(data.get("url", "")).strip())
        if error:
            return jsonify(error=error), 400
        return jsonify(report)

    return app


if __name__ == "__main__":
    create_app().run()