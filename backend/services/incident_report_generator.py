"""
Incident Report Generator Service
==================================
Generates PDF incident reports for detected phishing threats.
These reports are stored in the reports folder and can be accessed via API.
"""

import os
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
import json

# Try to import reportlab for PDF generation
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, KeepTogether
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    print("Warning: ReportLab not installed. PDF generation will be unavailable.")


@dataclass
class IncidentReport:
    """Data class for incident report metadata."""
    report_id: str
    threat_id: str
    filename: str
    filepath: str
    generated_at: str
    threat_type: str
    severity: str
    confidence: float
    email_subject: str
    email_sender: str
    status: str


class IncidentReportGenerator:
    """
    Generates PDF incident reports for phishing threats.
    """
    
    def __init__(self, reports_dir: str = None):
        """Initialize the report generator."""
        # Set default reports directory
        if reports_dir is None:
            configured_reports_dir = os.getenv("INCIDENT_REPORTS_DIR")
            if configured_reports_dir:
                self.reports_dir = configured_reports_dir
            else:
                # Go up from backend/services to project root, then to reports
                self.reports_dir = os.path.join(
                    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
                    "reports"
                )
        else:
            self.reports_dir = reports_dir
        
        # Create reports directory if it doesn't exist
        os.makedirs(self.reports_dir, exist_ok=True)
        
        # Reports metadata storage (in-memory, could be persisted to DB)
        self._reports_metadata: List[Dict] = []
        
        # Load existing reports metadata
        self._load_metadata()
        
        print(f"IncidentReportGenerator initialized. Reports dir: {self.reports_dir}")
    
    def _load_metadata(self):
        """Load existing reports metadata from JSON file."""
        metadata_file = os.path.join(self.reports_dir, "reports_metadata.json")
        if os.path.exists(metadata_file):
            try:
                with open(metadata_file, 'r') as f:
                    self._reports_metadata = json.load(f)
                print(f"Loaded {len(self._reports_metadata)} existing report records")
            except Exception as e:
                print(f"Warning: Error loading reports metadata: {e}")
                self._reports_metadata = []
    
    def _save_metadata(self):
        """Save reports metadata to JSON file."""
        metadata_file = os.path.join(self.reports_dir, "reports_metadata.json")
        try:
            with open(metadata_file, 'w') as f:
                json.dump(self._reports_metadata, f, indent=2)
        except Exception as e:
            print(f"Warning: Error saving reports metadata: {e}")
    
    def generate_incident_report(
        self,
        threat_data: Dict[str, Any],
        pipeline_results: Dict[str, Any] = None,
        report_id: Optional[str] = None,
    ) -> Optional[IncidentReport]:
        """
        Generate a professionally structured PDF incident report for any detected threat.
        
        Args:
            threat_data: Dictionary containing threat information
            pipeline_results: Optional pipeline results with detection details
            
        Returns:
            IncidentReport object with metadata, or None if generation failed
        """
        if not REPORTLAB_AVAILABLE:
            print("Warning: ReportLab not available, cannot generate PDF report")
            return None

        # The phishing backup CLI gates the same Mongo workflow before it
        # copies case data and PDFs.  Check before creating a PDF or metadata
        # record so a quiesced backup cannot race report generation.
        try:
            try:
                from database.connection import get_collection
                from services.phishing_backup_restore import BackupError, assert_writes_allowed
            except ImportError:
                from backend.database.connection import get_collection
                from backend.services.phishing_backup_restore import BackupError, assert_writes_allowed
            report_collection = get_collection("incident_reports")
            if report_collection is not None:
                assert_writes_allowed(report_collection)
        except Exception as exc:
            if isinstance(exc, BackupError):
                raise
            # Preserve the existing report generator fallback when the
            # optional database connection is unavailable.
            pass
        
        try:
            threat_id = threat_data.get("threat_id", threat_data.get("incident_id", f"THR-{uuid.uuid4().hex[:8].upper()}"))
            # Callers that own an idempotency key provide a deterministic ID.
            # Legacy callers retain the original unique-ID behavior.
            report_id = report_id or f"RPT-{uuid.uuid4().hex[:8].upper()}"
            
            # Detect threat type from data
            threat_type = self._detect_threat_type(threat_data, pipeline_results)
            
            # Generate filename with threat ID (use existing format if provided)
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            filename = f"incident_report_{threat_id}.pdf"
            filepath = os.path.join(self.reports_dir, filename)
            
            # Extract common threat details
            detected_at = threat_data.get("detected_at", threat_data.get("timestamp", datetime.now(timezone.utc).isoformat()))
            severity = threat_data.get("severity", "MEDIUM")
            confidence = threat_data.get("confidence", 0)
            status = threat_data.get("status", "Resolved")
            
            # Extract pipeline results if available
            detection_result = {}
            explainability_result = {}
            response_result = {}
            report_result = {}
            
            if pipeline_results:
                detection_result = pipeline_results.get("detection", {})
                explainability_result = pipeline_results.get("explainability", {})
                response_result = pipeline_results.get("response", {})
                report_result = pipeline_results.get("report", {})
            response_result = dict(response_result or {})
            for field in ("run_id", "scenario_id", "scenario_version"):
                if threat_data.get(field) is not None:
                    response_result[field] = threat_data[field]
            
            # Extract actions taken
            actions_taken = (
                threat_data.get("actions_taken", []) or
                response_result.get("actions_executed", []) or
                [threat_data.get("action_taken")] if threat_data.get("action_taken") else
                ["alert_generated"]
            )
            action_records = (threat_data.get("action_records") or threat_data.get("response_actions") or response_result.get("action_records") or [])
            
            # Extract threat-specific details based on type
            threat_details = self._extract_threat_details(threat_data, threat_type, detection_result)
            
            # Generate PDF
            self._create_pdf_report(
                filepath=filepath,
                report_id=report_id,
                threat_id=threat_id,
                threat_type=threat_type,
                detected_at=detected_at,
                severity=severity,
                confidence=confidence,
                status=status,
                actions_taken=actions_taken,
                action_records=action_records,
                threat_details=threat_details,
                detection_result=detection_result,
                explainability_result=explainability_result,
                response_result=response_result,
                report_result=report_result,
                report_context=threat_data,
            )
            
            # Create report metadata
            report = IncidentReport(
                report_id=report_id,
                threat_id=threat_id,
                filename=filename,
                filepath=filepath,
                generated_at=datetime.now(timezone.utc).isoformat(),
                threat_type=threat_type,
                severity=severity,
                confidence=confidence,
                email_subject=threat_details.get("subject", "N/A"),
                email_sender=threat_details.get("source", "Unknown"),
                status=status
            )
            
            # Store metadata
            report_dict = {
                "report_id": report.report_id,
                "threat_id": report.threat_id,
                "filename": report.filename,
                "filepath": report.filepath,
                "generated_at": report.generated_at,
                "threat_type": report.threat_type,
                "severity": report.severity,
                "confidence": report.confidence,
                "email_subject": report.email_subject,
                "email_sender": report.email_sender,
                "status": report.status,
                "detected_at": detected_at
            }
            for field in ("run_id", "scenario_id", "scenario_version"):
                if threat_data.get(field) is not None:
                    report_dict[field] = threat_data[field]
            self._reports_metadata = [item for item in self._reports_metadata if item.get("report_id") != report_id]
            self._reports_metadata.append(report_dict)
            self._save_metadata()
            
            # Also store to database
            self._store_report_to_db(report_dict)
            
            print(f"Generated {threat_type} incident report: {filename}")
            return report
            
        except Exception as e:
            print(f"Error generating incident report: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def _detect_threat_type(self, threat_data: Dict[str, Any], pipeline_results: Dict[str, Any] = None) -> str:
        """Detect the type of threat from the data."""
        # Check explicit type field
        if "type" in threat_data:
            threat_type = str(threat_data["type"]).lower()
            if "malware" in threat_type:
                return "Malware"
            elif "ransomware" in threat_type:
                return "Ransomware"
            elif "credential" in threat_type or "stuffing" in threat_type:
                return "Credential Stuffing"
            elif "phishing" in threat_type:
                return "Phishing"
        
        # Check for malware indicators
        if any(key in threat_data for key in ["filename", "file_hash", "file_type", "sample_id"]):
            return "Malware"
        
        # Check for ransomware indicators
        if any(key in threat_data for key in ["command", "process_name", "source_host"]):
            return "Ransomware"
        
        # Check pipeline results
        if pipeline_results:
            detection = pipeline_results.get("detection", {})
            if detection.get("threat_type"):
                return detection["threat_type"].title()
        
        # Default to phishing
        return "Phishing"
    
    def _extract_threat_details(self, threat_data: Dict[str, Any], threat_type: str, detection_result: Dict[str, Any]) -> Dict[str, Any]:
        """Extract threat-specific details based on type."""
        details = {}
        
        if threat_type == "Phishing":
            details["subject"] = threat_data.get("email_subject", threat_data.get("subject", "No Subject"))
            details["source"] = threat_data.get("email_sender", threat_data.get("sender", "Unknown"))
            details["recipient"] = threat_data.get("recipient", "N/A")
            details["content_preview"] = threat_data.get("email_preview", threat_data.get("content", ""))[:500]
            details["email_id"] = threat_data.get("email_id", "N/A")
            
        elif threat_type == "Malware":
            details["subject"] = threat_data.get("filename", "Unknown File")
            details["source"] = "File System Scan"
            details["file_hash"] = threat_data.get("file_hash", "N/A")
            details["file_size"] = threat_data.get("file_size", 0)
            details["file_type"] = threat_data.get("file_type", "Unknown")
            details["sample_id"] = threat_data.get("sample_id", "N/A")
            details["model_used"] = detection_result.get("model_used", "behavioral_analysis")
            
        elif threat_type == "Ransomware":
            details["subject"] = threat_data.get("command", "Suspicious Command")
            details["source"] = threat_data.get("source_host", "Unknown Host")
            details["process_name"] = threat_data.get("process_name", "N/A")
            details["user"] = threat_data.get("user", "N/A")
            details["command_id"] = threat_data.get("command_id", "N/A")
            details["behavior_categories"] = threat_data.get("behavior_categories", [])

        elif threat_type == "Credential Stuffing":
            details["subject"] = threat_data.get("account", "Unknown account")
            details["source"] = threat_data.get("source_ip", "Unknown source IP")
            details["login_outcome"] = threat_data.get("login_outcome", "Unknown")
        
        return details
    
    def _create_pdf_report(
        self,
        filepath: str,
        report_id: str,
        threat_id: str,
        threat_type: str,
        detected_at: str,
        severity: str,
        confidence: float,
        status: str,
        actions_taken: List[str],
        threat_details: Dict[str, Any],
        detection_result: Dict,
        explainability_result: Dict,
        response_result: Dict,
        report_result: Dict,
        action_records: Optional[List[Dict[str, Any]]] = None,
        report_context: Optional[Dict[str, Any]] = None,
    ):
        """Create a professionally structured PDF report file."""
        report_context = report_context or {}
        doc = SimpleDocTemplate(filepath, pagesize=letter, topMargin=0.5*inch, bottomMargin=0.5*inch)
        styles = getSampleStyleSheet()
        story = []
        
        # Parse detected_at timestamp
        try:
            if isinstance(detected_at, str):
                dt = datetime.fromisoformat(detected_at.replace('Z', '+00:00'))
            else:
                dt = datetime.now(timezone.utc)
        except:
            dt = datetime.now(timezone.utc)
        
        detection_date = dt.strftime("%B %d, %Y")
        detection_time = dt.strftime("%H:%M:%S UTC")
        
        # Custom styles
        title_style = ParagraphStyle(
            'Title',
            parent=styles['Heading1'],
            fontSize=18,
            alignment=TA_CENTER,
            spaceAfter=20,
            textColor=colors.HexColor('#1e3a5f')
        )
        
        header_style = ParagraphStyle(
            'Header',
            parent=styles['Heading2'],
            fontSize=14,
            spaceBefore=15,
            spaceAfter=10,
            textColor=colors.HexColor('#2563eb'),
            borderPadding=5
        )
        
        normal_style = styles['Normal']
        
        # Severity color
        severity_colors = {
            "CRITICAL": colors.HexColor('#dc2626'),
            "HIGH": colors.HexColor('#ea580c'),
            "MEDIUM": colors.HexColor('#ca8a04'),
            "LOW": colors.HexColor('#16a34a')
        }
        severity_color = severity_colors.get(severity.upper(), colors.gray)
        
        # Title with threat type
        threat_icons = {"Phishing": "📧", "Malware": "🦠", "Ransomware": "🔒"}
        icon = threat_icons.get(threat_type, "⚠️")
        story.append(Paragraph(f"{icon} {threat_type.upper()} INCIDENT REPORT", title_style))
        story.append(Paragraph("Autonomous Cyber Defense System (ACDS)", 
                               ParagraphStyle('Subtitle', parent=normal_style, alignment=TA_CENTER, textColor=colors.gray)))
        story.append(Spacer(1, 0.2 * inch))
        
        # Report Info Box - Clean and Professional
        report_info = [
                ["Report ID:", report_id],
                ["Threat ID:", threat_id],
                ["Case ID:", report_context.get("case_id", threat_id)],
                ["Module:", report_context.get("module", threat_type)],
                ["Source:", report_context.get("source", "Synthetic/recorded event")],
                ["Event ID:", report_context.get("event_id", "N/A")],
                ["Detection Date:", detection_date],
                ["Detection Time:", detection_time],
                ["Report Generated:", datetime.now(timezone.utc).strftime("%B %d, %Y at %H:%M:%S UTC")],
                ["Snapshot Version:", report_context.get("case_version", "N/A")],
                ["Analyst Decision:", report_context.get("analyst_decision", "Not recorded")],
                ["Response State:", report_context.get("response_status", response_result.get("status", "Not recorded"))],
                ["Status:", status.title()]
            ]
        if response_result.get("run_id") or response_result.get("scenario_id"):
            report_info.extend([
                ["Demo Run ID:", response_result.get("run_id", "N/A")],
                ["Scenario:", f"{response_result.get('scenario_id', 'N/A')} v{response_result.get('scenario_version', 'N/A')}"],
            ])
        
        info_table = Table(report_info, colWidths=[1.5*inch, 5*inch])
        info_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f1f5f9')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#334155')),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e2e8f0')),
        ]))
        story.append(info_table)
        story.append(Spacer(1, 0.3 * inch))
        
        # Threat Summary Section
        # Format confidence
        conf_display = f"{confidence:.1f}%" if confidence > 1 else f"{confidence*100:.1f}%"
        
        # Build threat data based on type
        threat_data = [
            ["Threat Type:", threat_type],
            ["Severity Level:", severity.upper()],
            [
                "Phishing Probability:" if threat_type == "Phishing" else "Detection Confidence:",
                conf_display,
            ],
        ]

        raw_detection_mode = (
            detection_result.get("mode")
            or detection_result.get("detection_mode")
            or detection_result.get("model_used")
            or "unavailable"
        )
        detection_mode = str(raw_detection_mode)
        if detection_mode in {"rule_based", "heuristic", "fallback_rule_based"}:
            detection_mode = f"Heuristic ({detection_mode})"
        elif detection_mode in {"ml_model", "model", "trained_model"}:
            detection_mode = f"Trained model ({detection_mode})"
        else:
            detection_mode = detection_mode.replace("_", " ")
        threat_data.append(["Detection Mode:", detection_mode])
        
        # Add type-specific fields
        if threat_type == "Phishing":
            subject = threat_details.get("subject", "N/A")
            threat_data.append(["Email Subject:", subject[:70] + "..." if len(subject) > 70 else subject])
            threat_data.append(["Sender Address:", threat_details.get("source", "Unknown")])
            threat_data.append(["Recipient:", threat_details.get("recipient", "N/A")])
            threat_data.append(["Email ID:", threat_details.get("email_id", "N/A")])
            
        elif threat_type == "Malware":
            threat_data.append(["File Name:", threat_details.get("subject", "Unknown")])
            threat_data.append(["File Hash (SHA256):", threat_details.get("file_hash", "N/A")])
            threat_data.append(["File Size:", f"{threat_details.get('file_size', 0):,} bytes"])
            threat_data.append(["File Type:", threat_details.get("file_type", "Unknown")])
            threat_data.append(["Sample ID:", threat_details.get("sample_id", "N/A")])
            threat_data.append(["Detection Model:", threat_details.get("model_used", "N/A")])
            
        elif threat_type == "Ransomware":
            threat_data.append(["Suspicious Command:", threat_details.get("subject", "N/A")])
            threat_data.append(["Source Host:", threat_details.get("source", "Unknown")])
            threat_data.append(["Process Name:", threat_details.get("process_name", "N/A")])
            threat_data.append(["User Account:", threat_details.get("user", "N/A")])
            threat_data.append(["Command ID:", threat_details.get("command_id", "N/A")])

        elif threat_type == "Credential Stuffing":
            threat_data.append(["Account:", threat_details.get("subject", "Unknown")])
            threat_data.append(["Source IP:", threat_details.get("source", "Unknown")])
            threat_data.append(["Observed outcome:", threat_details.get("login_outcome", "Unknown")])
        
        threat_table = Table(threat_data, colWidths=[1.5*inch, 5*inch])
        threat_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#fef3c7')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#334155')),
            ('TEXTCOLOR', (1, 1), (1, 1), severity_color),  # Severity value colored
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 1), (1, 1), 'Helvetica-Bold'),  # Severity value bold
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#fde68a')),
        ]))
        # Keep the summary heading and table together.  Without this, the
        # final summary row can be stranded at the top of the next page.
        story.append(KeepTogether([
            Paragraph("THREAT SUMMARY", header_style),
            threat_table,
            Spacer(1, 0.2 * inch),
        ]))
        
        # Content/Details Preview (type-specific)
        if threat_type == "Phishing" and threat_details.get("content_preview"):
            story.append(Paragraph("EMAIL CONTENT PREVIEW", header_style))
            safe_content = threat_details["content_preview"].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            content_style = ParagraphStyle(
                'Content',
                parent=normal_style,
                fontSize=9,
                textColor=colors.HexColor('#475569'),
                backColor=colors.HexColor('#f8fafc'),
                borderPadding=10,
                leftIndent=10,
                rightIndent=10
            )
            story.append(Paragraph(f"<i>{safe_content[:400]}...</i>", content_style))
            story.append(Spacer(1, 0.2 * inch))
        
        elif threat_type == "Ransomware" and threat_details.get("behavior_categories"):
            story.append(Paragraph("BEHAVIOR CATEGORIES DETECTED", header_style))
            behaviors = threat_details["behavior_categories"]
            behavior_text = "<br/>".join([f"• {b.replace('_', ' ').title()}" for b in behaviors[:5]])
            story.append(Paragraph(behavior_text, normal_style))
            story.append(Spacer(1, 0.2 * inch))
        
        # Detection Analysis
        story.append(Paragraph("DETECTION ANALYSIS", header_style))
        
        # Get evidence and indicators from explainability
        evidence = explainability_result.get("evidence", [])
        iocs = explainability_result.get("iocs", {})
        indicators = explainability_result.get("indicators", {})
        
        analysis_parts = []
        
        if evidence:
            analysis_parts.append(f"<b>Key Evidence:</b><br/>")
            for ev in evidence[:4]:
                analysis_parts.append(f"• {ev}<br/>")
            analysis_parts.append("<br/>")
        
        if threat_type == "Phishing":
            suspicious_urls = iocs.get("suspicious_urls", [])
            keywords = iocs.get("keywords", [])
            if suspicious_urls:
                analysis_parts.append(f"<b>Suspicious URLs:</b><br/>")
                for url in suspicious_urls[:3]:
                    analysis_parts.append(f"• {url}<br/>")
                analysis_parts.append("<br/>")
            if keywords:
                analysis_parts.append(f"<b>Trigger Keywords:</b> {', '.join(keywords[:6])}<br/>")
        
        elif threat_type == "Malware":
            if indicators:
                analysis_parts.append(f"<b>Behavioral Indicators:</b><br/>")
                for key, value in list(indicators.items())[:5]:
                    analysis_parts.append(f"• {key.replace('_', ' ').title()}: {value}<br/>")
        
        elif threat_type == "Ransomware":
            behaviors = threat_details.get("behavior_categories", [])
            if behaviors:
                analysis_parts.append(f"<b>Malicious Behaviors:</b> {', '.join([b.replace('_', ' ').title() for b in behaviors])}<br/>")

        elif threat_type == "Credential Stuffing":
            analysis_parts.append("<b>Interpretation:</b> Failed-login patterns indicate suspicious credential-stuffing activity; they do not confirm account compromise.<br/>")
        
        if analysis_parts:
            story.append(Paragraph(''.join(analysis_parts), normal_style))
        else:
            story.append(Paragraph("Threat detected based on behavioral analysis and pattern matching.", normal_style))
        
        story.append(Spacer(1, 0.2 * inch))
        
        # Automated Response Actions
        story.append(Paragraph("ACTIONS TAKEN", header_style))
        
        # Get action timestamp if available
        action_time = response_result.get("timestamp", dt.strftime("%Y-%m-%d %H:%M:%S UTC"))
        
        actions_display = []

        def _outcome_label(status_value, mode_value):
            outcome = str(status_value).replace("_", " ").title() if status_value else "Outcome not recorded"
            mode = str(mode_value).replace("_", " ").title() if mode_value else "Execution mode not recorded"
            return f"{outcome} ({mode})"

        for action in (action_records or actions_taken):
            if not action:
                continue
            if isinstance(action, dict) and isinstance(action.get("actions"), list):
                # Persisted response executions contain the recorded action
                # list plus one recorded outcome/mode for the execution.
                for recorded_action in action["actions"]:
                    if isinstance(recorded_action, dict):
                        action_name = str(recorded_action.get("action") or recorded_action.get("action_type") or "Action not recorded")
                    else:
                        action_name = str(recorded_action)
                    actions_display.append([
                        action_name.replace("_", " ").title(),
                        _outcome_label(action.get("status") or action.get("action_status"), action.get("execution_mode")),
                    ])
            elif isinstance(action, dict):
                action_name = str(action.get("action") or action.get("action_type") or "Action not recorded")
                actions_display.append([
                    action_name.replace("_", " ").title(),
                    _outcome_label(action.get("status") or action.get("action_status"), action.get("execution_mode")),
                ])
            else:
                actions_display.append([
                    str(action).replace("_", " ").title(),
                    _outcome_label(None, None),
                ])
        if actions_display:
            actions_table = Table(actions_display, colWidths=[4*inch, 2*inch])
            actions_table.setStyle(TableStyle([
                ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor('#16a34a')),
                ('TEXTCOLOR', (1, 0), (1, -1), colors.HexColor('#059669')),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f0fdf4')),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#86efac')),
            ]))
            story.append(KeepTogether([
                Paragraph(f"<i>Recorded response actions at: {action_time}; execution mode is shown below and does not imply real enforcement.</i>",
                          ParagraphStyle('ActionTime', parent=normal_style, fontSize=9, leading=11, textColor=colors.gray)),
                Spacer(1, 0.1 * inch),
                actions_table,
            ]))
        else:
            story.append(Paragraph("No response was executed; recommendations only. No real enforcement was performed. Alert generated and logged for security team review.", normal_style))
        
        story.append(Spacer(1, 0.3 * inch))
        
        # Recommendations (type-specific)
        story.append(Paragraph("RECOMMENDATIONS", header_style))
        
        if threat_type == "Phishing":
            recommendations = [
                "1. Do not interact with any links or attachments from this email",
                "2. Report this incident to your IT security team immediately",
                "3. If credentials were entered, change passwords immediately",
                "4. Enable multi-factor authentication on all sensitive accounts",
                "5. Review other emails from this sender for potential threats",
                "6. Educate users about phishing indicators and safe email practices"
            ]
        elif threat_type == "Malware":
            recommendations = [
                "1. Quarantine the infected file immediately",
                "2. Run a full system antivirus scan on the affected machine",
                "3. Disconnect the affected system from the network if necessary",
                "4. Review system logs for signs of lateral movement",
                "5. Update antivirus signatures and security patches",
                "6. Implement application whitelisting to prevent unauthorized executables"
            ]
        elif threat_type == "Ransomware":
            recommendations = [
                "1. Immediately isolate the affected system from the network",
                "2. Do NOT pay any ransom demands",
                "3. Restore data from clean, verified backups",
                "4. Scan all systems for indicators of compromise",
                "5. Review and strengthen backup procedures",
                "6. Implement network segmentation to limit ransomware spread",
                "7. Report the incident to law enforcement and regulatory bodies"
            ]
        elif threat_type == "Credential Stuffing":
            recommendations = [
                "1. Review the targeted accounts and source IP evidence",
                "2. Require analyst approval before any account or IP control",
                "3. Confirm successful logins and account ownership with the identity team",
                "4. Treat this report as suspicious activity, not confirmed compromise",
            ]
        else:
            recommendations = [
                "1. Review the threat details and take appropriate containment actions",
                "2. Notify the security team and relevant stakeholders",
                "3. Document all findings and actions taken",
                "4. Conduct a post-incident review to improve defenses"
            ]
        
        for rec in recommendations:
            story.append(Paragraph(rec, ParagraphStyle('Rec', parent=normal_style, leftIndent=20, fontSize=10, spaceBefore=3)))
        
        story.append(Spacer(1, 0.4 * inch))
        
        # Footer
        footer_style = ParagraphStyle(
            'Footer',
            parent=normal_style,
            fontSize=8,
            textColor=colors.gray,
            alignment=TA_CENTER
        )
        story.append(Paragraph(
            "This report was automatically generated by the Autonomous Cyber Defense System (ACDS)",
            footer_style
        ))
        story.append(Paragraph(
            f"© {datetime.now().year} ACDS Security Platform",
            footer_style
        ))
        
        # Build PDF
        doc.build(story)
    
    def _store_report_to_db(self, report_dict: Dict):
        """Store report metadata to MongoDB."""
        try:
            from database.connection import get_collection
            
            reports_col = get_collection("incident_reports")
            if reports_col is not None:
                reports_col.update_one(
                    {"report_id": report_dict["report_id"]},
                    {"$setOnInsert": report_dict.copy()},
                    upsert=True,
                )
                print(f"Report metadata stored in MongoDB: {report_dict['report_id']}")
        except Exception as e:
            print(f"Warning: Could not store report to database: {e}")
    
    def get_reports(self, limit: int = 50) -> List[Dict]:
        """Get list of generated reports."""
        all_reports = []
        
        # First try database
        try:
            from database.connection import get_collection
            
            reports_col = get_collection("incident_reports")
            if reports_col is not None:
                cursor = reports_col.find({}).sort([("generated_at", -1)]).limit(limit)
                for report in cursor:
                    report["_id"] = str(report.get("_id"))
                    all_reports.append(report)
                print(f"Fetched {len(all_reports)} reports from database")
        except Exception as e:
            print(f"Warning: Could not fetch reports from database: {e}")
        
        # Also check in-memory metadata for any reports not yet in DB
        if self._reports_metadata:
            db_report_ids = {r.get("report_id") for r in all_reports}
            for report in self._reports_metadata:
                if report.get("report_id") not in db_report_ids:
                    all_reports.append(report)
        
        # Sort by generated_at descending and limit
        all_reports = sorted(all_reports, key=lambda x: x.get("generated_at", ""), reverse=True)[:limit]
        return all_reports
    
    def get_report_by_id(self, report_id: str) -> Optional[Dict]:
        """Get a specific report by ID."""
        for report in self._reports_metadata:
            if report.get("report_id") == report_id:
                return report
        try:
            from database.connection import get_collection
            reports_col = get_collection("incident_reports")
            if reports_col is not None:
                report = reports_col.find_one({"report_id": report_id}, {"_id": 0})
                if report:
                    return report
        except Exception as e:
            print(f"Warning: Could not fetch report metadata: {e.__class__.__name__}")
        return None
    
    def get_report_filepath(self, report_id: str) -> Optional[str]:
        """Get the filepath of a report by ID."""
        report = self.get_report_by_id(report_id)
        if report:
            return report.get("filepath")
        return None


# Global instance
_report_generator: Optional[IncidentReportGenerator] = None


def get_incident_report_generator() -> IncidentReportGenerator:
    """Get or create the incident report generator instance."""
    global _report_generator
    if _report_generator is None:
        _report_generator = IncidentReportGenerator()
    return _report_generator
