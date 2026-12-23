from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "output" / "pdf" / "WAFinity_Final_Year_Project_Presentation_Questions.pdf"


SECTIONS = [
    (
        "Project Overview",
        [
            (
                "What is WAFinity and what problem does it solve?",
                "It is a hybrid Web Application Firewall that checks HTTP requests for common web attacks and suspicious patterns before allowing them.",
            ),
            (
                "Why did you choose a Web Application Firewall as your final year project?",
                "Web applications are common attack targets, and WAFs are practical systems for demonstrating cybersecurity, web development, and machine learning together.",
            ),
            (
                "What is the main objective of your project?",
                "To detect and block known attacks like SQL injection and XSS, and to flag obfuscated or unknown attacks using anomaly detection.",
            ),
            (
                "What makes your project different from a simple input validator?",
                "It combines rule-based signatures, ML-based feature analysis, URL security auditing, authentication, logging, and a dashboard interface.",
            ),
            (
                "Who are the intended users of this system?",
                "Administrators, developers, and security teams who want to test or monitor suspicious web requests and URL security posture.",
            ),
            (
                "What are the major modules in your project?",
                "Frontend dashboard, Flask routes, signature checker, ML checker, feature extractor, URL auditor, authentication, logging, and report generation.",
            ),
            (
                "Can this project replace a commercial WAF?",
                "No. It is a prototype/academic implementation. Commercial WAFs include large rule sets, traffic scaling, tuning, and enterprise integrations.",
            ),
            (
                "What are the limitations of your current implementation?",
                "Limited training data, limited signatures, in-memory rate limiting, local prototype deployment, and no full reverse proxy integration for production traffic.",
            ),
        ],
    ),
    (
        "Architecture And Flow",
        [
            (
                "Explain the request flow in WAFinity.",
                "The user submits a request in the dashboard, Flask receives it, the signature checker analyzes it, and suspicious obfuscated input is passed to feature extraction and ML prediction.",
            ),
            (
                "Why did you use Flask?",
                "Flask is lightweight, easy to structure with blueprints, and suitable for building a focused cybersecurity prototype quickly.",
            ),
            (
                "What is the role of app.py?",
                "It creates the Flask app, configures session cookies, registers the main and proxy blueprints, and starts the app when executed.",
            ),
            (
                "Why did you separate routes into main.py and proxy.py?",
                "main.py handles page navigation and login, while proxy.py handles JSON security operations such as request checking and URL scanning.",
            ),
            (
                "What is the purpose of Flask blueprints in your project?",
                "Blueprints organize routes into logical groups and keep the application easier to maintain.",
            ),
            (
                "What happens when the signature checker returns valid?",
                "The request is marked safe and logged as valid without needing ML prediction.",
            ),
            (
                "What happens when the signature checker returns malicious?",
                "The request is immediately blocked and logged as a malicious signature-based detection.",
            ),
            (
                "What happens when the signature checker returns obfuscated?",
                "Feature extraction runs and the ML model predicts whether the request should be treated as malicious or valid.",
            ),
        ],
    ),
    (
        "Signature-Based Detection",
        [
            (
                "What is signature-based detection?",
                "It matches input against known attack patterns, such as SQL keywords, script tags, JavaScript events, SSRF patterns, and encoded payload indicators.",
            ),
            (
                "Give examples of attacks detected by your signature checker.",
                "SQL injection, XSS, HTML injection, CSRF-like payloads, SSRF attempts, JavaScript execution payloads, and suspicious comments.",
            ),
            (
                "Why is signature-based detection fast?",
                "It uses regular expression matching, which can quickly detect known strings or patterns without model inference.",
            ),
            (
                "What is a weakness of signature-based detection?",
                "It can miss new or heavily obfuscated attacks and may create false positives if patterns are too broad.",
            ),
            (
                "Why do you normalize input using split and join before matching?",
                "It reduces extra whitespace differences so patterns are easier to detect consistently.",
            ),
            (
                "Why are regular expressions useful in this project?",
                "They allow flexible pattern matching for many forms of SQL injection, XSS, and suspicious URL or HTML fragments.",
            ),
            (
                "How would you reduce false positives in signature rules?",
                "Use context-aware parsing, stricter rules, allowlists for safe routes, rule severity levels, and testing against normal traffic.",
            ),
            (
                "How would you update the signature database?",
                "Add new tested regex patterns from OWASP, CVE research, logs, and real attack samples, then validate them using regression tests.",
            ),
        ],
    ),
    (
        "Machine Learning Detection",
        [
            (
                "Why did you include machine learning in a WAF?",
                "ML helps detect suspicious or obfuscated attacks that may not match direct signatures.",
            ),
            (
                "When is the ML model used in your current flow?",
                "Only when signature detection marks a request as obfuscated.",
            ),
            (
                "What features are extracted for ML prediction?",
                "URI length, GET length, POST length, entropy of each part, numeric-to-text ratio, and special character count.",
            ),
            (
                "Why is entropy useful for detecting obfuscation?",
                "Encoded or random-looking payloads often have unusual character distribution, which increases entropy.",
            ),
            (
                "What does numeric-to-text ratio indicate?",
                "It can highlight unusual payloads with many numbers, encoded values, or numeric injection patterns.",
            ),
            (
                "Why count special characters?",
                "Attack payloads often include characters like quotes, brackets, slashes, semicolons, equals signs, and angle brackets.",
            ),
            (
                "What output does your ML model produce?",
                "The model predicts 1 for malicious and 0 for valid.",
            ),
            (
                "How would you improve the ML model?",
                "Use a larger labeled dataset, cross-validation, more semantic features, model explainability, and continuous retraining from reviewed logs.",
            ),
            (
                "What is the risk of using ML in security systems?",
                "The model can produce false positives or false negatives, and attackers may adapt payloads to evade learned patterns.",
            ),
            (
                "Why not send every request to the ML model?",
                "The hybrid approach is faster: clear known attacks are handled by signatures, while ML is reserved for suspicious obfuscated cases.",
            ),
        ],
    ),
    (
        "Web Security Concepts",
        [
            (
                "What is SQL injection?",
                "It is an attack where malicious SQL is inserted into input fields to manipulate database queries.",
            ),
            (
                "What is Cross-Site Scripting?",
                "XSS injects malicious JavaScript or HTML into a page so it executes in another user's browser.",
            ),
            (
                "What is SSRF and how does your URL auditor reduce its risk?",
                "SSRF tricks a server into requesting internal resources. The auditor blocks localhost, private IPs, link-local addresses, and non-http schemes.",
            ),
            (
                "What is CSRF?",
                "Cross-Site Request Forgery forces a logged-in user to perform unwanted actions on a web application.",
            ),
            (
                "How does your project use CSRF protection?",
                "It generates a session token and expects matching tokens in forms or JSON request headers.",
            ),
            (
                "Why are HttpOnly cookies important?",
                "They reduce the impact of XSS by preventing JavaScript from reading sensitive cookies.",
            ),
            (
                "Why is SameSite important?",
                "It helps protect cookies from being sent in cross-site requests, reducing CSRF risk.",
            ),
            (
                "Why is the Secure cookie flag important?",
                "It ensures cookies are only sent over HTTPS.",
            ),
            (
                "Why should debug mode be disabled in production?",
                "Debug mode can expose sensitive stack traces and interactive debugging features.",
            ),
            (
                "Why is a secret key needed in Flask?",
                "It signs session cookies and protects session integrity.",
            ),
        ],
    ),
    (
        "URL Security Auditor",
        [
            (
                "What does the URL security scanner check?",
                "It checks URL safety, HTTP status, TLS certificate status, SPF, DMARC, and cookie security flags.",
            ),
            (
                "Why does the auditor normalize URLs?",
                "If a user enters a domain without a scheme, it adds https:// so scanning can proceed consistently.",
            ),
            (
                "Why does the auditor block private IP destinations?",
                "To prevent SSRF-style scanning of internal networks or local machine services.",
            ),
            (
                "What is SPF?",
                "Sender Policy Framework is a DNS TXT record that helps identify allowed mail servers for a domain.",
            ),
            (
                "What is DMARC?",
                "DMARC is an email authentication policy that builds on SPF and DKIM to reduce spoofing and phishing.",
            ),
            (
                "Why does WAFinity check TLS certificate expiry?",
                "Expired or soon-expiring certificates can cause trust issues and service outages.",
            ),
            (
                "How is the risk score calculated?",
                "The scanner adds weighted points for issues such as HTTP errors, missing TLS, missing DNS records, and weak cookie flags.",
            ),
            (
                "What are the risk levels used by the scanner?",
                "Below 35 is good, 35 to 69 is moderate, and 70 or above is high.",
            ),
            (
                "Why provide PDF and JSON reports?",
                "JSON is useful for machines and integrations, while PDF is useful for human review and submission.",
            ),
        ],
    ),
    (
        "Authentication And Access Control",
        [
            (
                "How does login work in your project?",
                "The user enters credentials, Flask compares them to configured values, and sets session authentication on success.",
            ),
            (
                "Where are admin credentials configured?",
                "They can be configured through environment variables, with fallback defaults in the code.",
            ),
            (
                "Why is using default credentials risky?",
                "Anyone who knows or guesses defaults can access the dashboard, so production deployments must set strong environment values.",
            ),
            (
                "What is rate limiting in the login flow?",
                "The project limits login attempts per IP within a 60-second window to slow brute-force attacks.",
            ),
            (
                "How are protected JSON routes secured?",
                "They require a valid authenticated session, CSRF token, and request rate limit check.",
            ),
            (
                "What does compare_digest do?",
                "It performs constant-time comparison, reducing timing attack leakage when comparing secrets.",
            ),
            (
                "Why should SESSION_COOKIE_SECURE be enabled in production?",
                "It prevents session cookies from being sent over unencrypted HTTP connections.",
            ),
        ],
    ),
    (
        "Testing, Evaluation, And Demo",
        [
            (
                "How would you demonstrate SQL injection detection?",
                "Submit a request like /search?q=' OR '1'='1'; DROP TABLE users;-- and show that it is blocked.",
            ),
            (
                "How would you demonstrate XSS detection?",
                "Submit a payload like <script>alert('XSS')</script> and show the malicious verdict.",
            ),
            (
                "How would you demonstrate ML-based detection?",
                "Submit an encoded or obfuscated payload that triggers the obfuscated path and show the extracted features and ML verdict.",
            ),
            (
                "What logs does your system maintain?",
                "It writes detection events to logs/detections.log with the request and final status.",
            ),
            (
                "What metrics would you use to evaluate this WAF?",
                "Accuracy, recall, precision, false positive rate, false negative rate, latency, and throughput.",
            ),
            (
                "Why is recall important for a WAF?",
                "High recall means the system catches most malicious attacks, which is critical for security.",
            ),
            (
                "Why is false positive rate important?",
                "Too many false positives can block legitimate users and reduce trust in the system.",
            ),
            (
                "How would you test performance?",
                "Use repeated requests or load testing tools to measure average latency and maximum safe request rate.",
            ),
            (
                "What kind of dataset is needed for ML training?",
                "A labeled dataset of normal and malicious HTTP requests, including SQLi, XSS, encoded attacks, and benign traffic.",
            ),
        ],
    ),
    (
        "Implementation Details",
        [
            (
                "Which Python libraries are used in the project?",
                "Flask for the web app, joblib for loading the ML model, dnspython for DNS checks, ReportLab for PDF generation, and standard libraries for SSL, sockets, logging, and parsing.",
            ),
            (
                "Why is joblib used?",
                "It loads the serialized ML model from the .pkl file.",
            ),
            (
                "What is the role of templates?",
                "HTML templates render the landing page, login page, and dashboard.",
            ),
            (
                "What is the role of static files?",
                "CSS and JavaScript provide styling, dashboard interactions, request submission, URL scanning, and UI behavior.",
            ),
            (
                "What does the /check_request endpoint do?",
                "It receives request data, applies signature detection, optionally runs ML, logs the result, and returns a JSON verdict.",
            ),
            (
                "What does the /scan_url endpoint do?",
                "It scans a URL and returns a JSON summary of risk, findings, TLS, DNS, and cookie checks.",
            ),
            (
                "What does the /scan_url/report.pdf endpoint do?",
                "It generates and downloads a PDF report for a scanned URL.",
            ),
            (
                "Why do you use request.get_json()?",
                "The dashboard sends structured JSON data to the backend, which is easier to process than raw text alone.",
            ),
        ],
    ),
    (
        "Possible Improvement Questions",
        [
            (
                "How would you deploy this project in production?",
                "Use a production WSGI server, HTTPS, secure environment variables, persistent storage, centralized logging, and a real reverse proxy setup.",
            ),
            (
                "How can you make rate limiting production-ready?",
                "Use Redis or a database-backed limiter instead of in-memory dictionaries.",
            ),
            (
                "How can you make the WAF handle real traffic?",
                "Place it as middleware or a reverse proxy in front of an application and forward allowed requests to the backend.",
            ),
            (
                "How would you add user roles?",
                "Create user accounts with roles such as admin, analyst, and viewer, then protect routes based on permissions.",
            ),
            (
                "How would you improve reporting?",
                "Add charts, attack timelines, severity levels, remediation steps, and export formats like CSV and HTML.",
            ),
            (
                "How would you prevent attackers from bypassing regex signatures?",
                "Add canonicalization, decoding layers, parser-based detection, ML improvements, and continuously updated rules.",
            ),
            (
                "How would you handle encrypted HTTPS traffic in a real WAF?",
                "Terminate TLS at the WAF or reverse proxy, inspect decrypted requests, then forward traffic securely to the backend.",
            ),
            (
                "What future scope would you mention in your presentation?",
                "Real-time reverse proxy mode, larger ML dataset, dashboards with analytics, cloud deployment, and integration with OWASP CRS rules.",
            ),
        ],
    ),
]


def make_styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "Title",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=30,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#0B1720"),
            spaceAfter=8,
        ),
        "subtitle": ParagraphStyle(
            "Subtitle",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=10.5,
            leading=15,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#425466"),
            spaceAfter=18,
        ),
        "section": ParagraphStyle(
            "Section",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=15,
            leading=19,
            textColor=colors.HexColor("#009E91"),
            spaceBefore=10,
            spaceAfter=8,
        ),
        "question": ParagraphStyle(
            "Question",
            parent=base["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=9.4,
            leading=12.8,
            textColor=colors.HexColor("#102331"),
        ),
        "answer": ParagraphStyle(
            "Answer",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=8.8,
            leading=12.2,
            textColor=colors.HexColor("#364A59"),
        ),
        "small": ParagraphStyle(
            "Small",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=12,
            textColor=colors.HexColor("#5D6B78"),
        ),
    }


def header_footer(canvas, doc):
    canvas.saveState()
    width, height = A4
    canvas.setFillColor(colors.HexColor("#061317"))
    canvas.rect(0, height - 18 * mm, width, 18 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor("#00D9C7"))
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawString(18 * mm, height - 11 * mm, "WAFinity Final Year Project Viva Questions")
    canvas.setFillColor(colors.HexColor("#7C8B96"))
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(width - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    styles = make_styles()
    doc = BaseDocTemplate(
        str(OUTPUT),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=25 * mm,
        bottomMargin=16 * mm,
        title="WAFinity Final Year Project Presentation Questions",
        author="WAFinity",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="normal")
    doc.addPageTemplates([PageTemplate(id="main", frames=[frame], onPage=header_footer)])

    story = [
        Paragraph("WAFinity", styles["title"]),
        Paragraph("Final Year Project Presentation Questions With Quick Answer Hints", styles["subtitle"]),
        Paragraph(
            "Use these questions to prepare for your project viva. The short hints are not full memorized answers; they are reminders of the main points you should explain confidently.",
            styles["small"],
        ),
        Spacer(1, 8),
    ]

    question_number = 1
    for section_title, questions in SECTIONS:
        story.append(Paragraph(section_title, styles["section"]))
        for question, answer in questions:
            q = Paragraph(f"{question_number}. {question}", styles["question"])
            a = Paragraph(f"<b>Hint:</b> {answer}", styles["answer"])
            table = Table([[q], [a]], colWidths=[doc.width])
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F7FBFB")),
                        ("BOX", (0, 0), (-1, -1), 0.45, colors.HexColor("#CFE9E7")),
                        ("LEFTPADDING", (0, 0), (-1, -1), 7),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                        ("TOPPADDING", (0, 0), (-1, -1), 5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story.append(table)
            story.append(Spacer(1, 4.5))
            question_number += 1
        if section_title in {"Machine Learning Detection", "URL Security Auditor"}:
            story.append(PageBreak())

    story.append(Spacer(1, 6))
    story.append(Paragraph("Last-minute presentation tip", styles["section"]))
    story.append(
        Paragraph(
            "For each answer, follow this simple pattern: define the concept, connect it to your code, explain why it matters for security, and mention one possible improvement.",
            styles["small"],
        )
    )
    doc.build(story)
    return OUTPUT


if __name__ == "__main__":
    print(build_pdf())
