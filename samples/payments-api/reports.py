"""Report downloads for the payments sample."""
import os

from flask import Blueprint, request, send_file

reports = Blueprint("reports", __name__)
REPORT_DIR = "/var/reports"


@reports.route("/reports/download")
def download():
    name = request.args["file"]
    return send_file(os.path.join(REPORT_DIR, name))                    # path traversal
