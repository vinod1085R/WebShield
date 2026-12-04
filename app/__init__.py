from flask import Flask, render_template, request, jsonify

from scanner.engine import scan_website


def create_app():
    app = Flask(__name__)

    app.config["SECRET_KEY"] = "development-only-change-me"

    @app.route("/", methods=["GET"])
    def dashboard():
        return render_template("index.html")

    @app.route("/health", methods=["GET"])
    def health_check():
        return {
            "status": "healthy",
            "application": "WebShield",
            "message": "WebShield backend is running."
        }, 200

    @app.route("/api/scan", methods=["POST"])
    def scan():
        # Read the submitted JSON.
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "status": "error",
                "error": "Please submit a valid JSON request."
            }), 400

        target_url = data.get("url")

        if not isinstance(target_url, str) or not target_url.strip():
            return jsonify({
                "status": "error",
                "error": "Please enter a website URL."
            }), 400

        try:
            result = scan_website(target_url)

            status_code = 200 if result["status"] == "completed" else 502

            return jsonify(result), status_code

        except ValueError as exc:
            return jsonify({
                "status": "error",
                "error": str(exc)
            }), 400

        except Exception:
            app.logger.exception("Unexpected error while scanning a website.")

            return jsonify({
                "status": "error",
                "error": "An unexpected error occurred while scanning."
            }), 500

    return app