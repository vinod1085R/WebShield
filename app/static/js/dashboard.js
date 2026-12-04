document.addEventListener("DOMContentLoaded", () => {
    const scanForm = document.getElementById("scan-form");
    const targetInput = document.getElementById("target-url");
    const scanButton = document.getElementById("scan-button");
    const scanMessage = document.getElementById("scan-message");

    const scoreElement = document.getElementById("security-score");
    const findingsElement = document.getElementById("total-findings");
    const highFindingsElement = document.getElementById("high-findings");
    const lastScanElement = document.getElementById("last-scan");

    const findingsCountElement = document.getElementById("findings-count");
    const findingsBody = document.getElementById("findings-body");

    if (!scanForm) {
        return;
    }

    scanForm.addEventListener("submit", async (event) => {
        event.preventDefault();

        const url = targetInput.value.trim();

        if (!url) {
            showMessage("Please enter a website URL.", "error");
            return;
        }

        scanButton.disabled = true;
        scanButton.textContent = "Scanning...";
        showMessage("Analyzing website security. Please wait...", "info");

        try {
            const response = await fetch("/api/scan", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ url })
            });

            const result = await response.json();

            if (!response.ok || result.status !== "completed") {
                throw new Error(
                    result.error || "The website scan could not be completed."
                );
            }

            displayResults(result);

            showMessage(
                `Scan completed successfully for ${result.target_url}`,
                "success"
            );
        } catch (error) {
            showMessage(error.message || "An unexpected error occurred.", "error");
        } finally {
            scanButton.disabled = false;
            scanButton.textContent = "Scan Website";
        }
    });

    function showMessage(message, type) {
        if (!scanMessage) return;

        scanMessage.textContent = message;
        scanMessage.className = `scan-message ${type}`;
    }

    function displayResults(result) {
        if (scoreElement) {
            scoreElement.textContent = result.score ?? "--";
        }

        if (findingsElement) {
            findingsElement.textContent = result.total_findings ?? 0;
        }

        if (highFindingsElement) {
            highFindingsElement.textContent =
                result.severity_breakdown?.High ?? 0;
        }

        if (lastScanElement) {
            lastScanElement.textContent =
                new Date().toLocaleTimeString([], {
                    hour: "2-digit",
                    minute: "2-digit"
                });
        }

        if (findingsCountElement) {
            findingsCountElement.textContent =
                `${result.total_findings ?? 0} findings`;
        }

        if (!findingsBody) return;

        findingsBody.replaceChildren();

        if (!result.findings || result.findings.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 4;
            cell.textContent = "No findings were reported by the configured checks.";

            row.appendChild(cell);
            findingsBody.appendChild(row);
            return;
        }

        result.findings.forEach((finding) => {
            const row = document.createElement("tr");

            addCell(row, finding.title || "Untitled finding");
            addCell(row, finding.category || "General");

            const severityCell = document.createElement("td");
            const badge = document.createElement("span");

            const severity = finding.severity || "Informational";
            badge.textContent = severity;
            badge.className = `severity-badge ${severity.toLowerCase()}`;

            severityCell.appendChild(badge);
            row.appendChild(severityCell);

            const detailsCell = document.createElement("td");
            const details = document.createElement("details");
            const summary = document.createElement("summary");
            const description = document.createElement("p");
            const recommendation = document.createElement("p");
            const evidence = document.createElement("p");

            summary.textContent = "View details";
            description.textContent =
                finding.description || "No description available.";
            recommendation.textContent =
                `Recommendation: ${finding.recommendation || "Review this configuration."}`;

            evidence.textContent = finding.evidence
                ? `Evidence: ${finding.evidence}`
                : "";

            details.append(summary, description, recommendation);

            if (finding.evidence) {
                details.appendChild(evidence);
            }

            detailsCell.appendChild(details);
            row.appendChild(detailsCell);

            findingsBody.appendChild(row);
        });
    }

    function addCell(row, text) {
        const cell = document.createElement("td");
        cell.textContent = text;
        row.appendChild(cell);
    }
});