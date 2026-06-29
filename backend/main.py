import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional
from datetime import datetime

from models import get_db, Case, Evidence, Investigation, ChainOfCustody
from agents import (run_investigation_agent, run_timeline_agent,
                    run_ioc_agent, run_risk_agent, run_correlation_agent)
from pdf_gen import generate_report

app = FastAPI(title="ForenSight AI", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "reports")


# ── Pydantic Schemas ──────────────────────────────────────────────────────────
class CaseCreate(BaseModel):
    title: str
    investigator: str
    description: Optional[str] = ""

class EvidenceCreate(BaseModel):
    case_id: int
    filename: str
    content: str
    submitted_by: str


# ── Cases ─────────────────────────────────────────────────────────────────────
@app.post("/cases", tags=["Cases"])
def create_case(body: CaseCreate, db: Session = Depends(get_db)):
    case = Case(**body.dict())
    db.add(case)
    db.commit()
    db.refresh(case)
    return {"id": case.id, "title": case.title, "investigator": case.investigator,
            "description": case.description, "created_at": case.created_at.isoformat()}

@app.get("/cases", tags=["Cases"])
def list_cases(db: Session = Depends(get_db)):
    cases = db.query(Case).order_by(Case.created_at.desc()).all()
    return [{"id": c.id, "title": c.title, "investigator": c.investigator,
             "description": c.description, "created_at": c.created_at.isoformat(),
             "evidence_count": len(c.evidences)} for c in cases]

@app.get("/cases/{case_id}", tags=["Cases"])
def get_case(case_id: int, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(404, "Case not found")
    return {"id": case.id, "title": case.title, "investigator": case.investigator,
            "description": case.description, "created_at": case.created_at.isoformat(),
            "evidence_count": len(case.evidences)}


# ── Evidence ──────────────────────────────────────────────────────────────────
@app.post("/evidence", tags=["Evidence"])
def submit_evidence(body: EvidenceCreate, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == body.case_id).first()
    if not case:
        raise HTTPException(404, "Case not found")
    ev = Evidence(**body.dict())
    db.add(ev)
    db.commit()
    db.refresh(ev)
    # Chain of custody: SUBMITTED
    coc = ChainOfCustody(evidence_id=ev.id, action="SUBMITTED",
                         actor=body.submitted_by,
                         detail=f"Evidence submitted to case: {case.title}")
    db.add(coc)
    db.commit()
    return {"id": ev.id, "filename": ev.filename, "case_id": ev.case_id,
            "submitted_at": ev.submitted_at.isoformat()}

@app.get("/evidence", tags=["Evidence"])
def list_evidence(case_id: Optional[int] = None, db: Session = Depends(get_db)):
    q = db.query(Evidence)
    if case_id:
        q = q.filter(Evidence.case_id == case_id)
    evs = q.order_by(Evidence.submitted_at.desc()).all()
    return [{"id": e.id, "filename": e.filename, "case_id": e.case_id,
             "submitted_by": e.submitted_by, "submitted_at": e.submitted_at.isoformat(),
             "has_investigation": e.investigation is not None} for e in evs]

@app.get("/evidence/{ev_id}", tags=["Evidence"])
def get_evidence(ev_id: int, db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == ev_id).first()
    if not ev:
        raise HTTPException(404, "Evidence not found")
    return {"id": ev.id, "filename": ev.filename, "case_id": ev.case_id,
            "content": ev.content, "submitted_by": ev.submitted_by,
            "submitted_at": ev.submitted_at.isoformat()}


# ── Investigation ─────────────────────────────────────────────────────────────
@app.post("/investigate/{ev_id}", tags=["Investigation"])
def run_investigation(ev_id: int, db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == ev_id).first()
    if not ev:
        raise HTTPException(404, "Evidence not found")
    if ev.investigation:
        db.delete(ev.investigation)
        db.commit()

    # Run all 5 agents
    findings   = run_investigation_agent(ev.content)
    timeline   = run_timeline_agent(ev.content)
    iocs       = run_ioc_agent(ev.content)
    risk       = run_risk_agent(ev.content)

    # Gather prior investigations for correlation (excluding current)
    prior = db.query(Investigation).filter(Investigation.evidence_id != ev_id).all()
    prior_data = [{"id": p.id, "evidence_id": p.evidence_id, "iocs": p.iocs or {}} for p in prior]
    correlation = run_correlation_agent(iocs, prior_data)

    # Generate PDF
    case = db.query(Case).filter(Case.id == ev.case_id).first()
    report_filename = generate_report(
        evidence_id=ev.id, evidence_filename=ev.filename,
        case_title=case.title if case else "Unknown",
        investigator=ev.submitted_by,
        findings=findings, timeline=timeline,
        iocs=iocs, risk=risk, correlation=correlation
    )

    inv = Investigation(
        evidence_id=ev.id,
        findings=findings,
        timeline=timeline,
        iocs=iocs,
        risk_score=risk["score"],
        risk_level=risk["level"],
        correlation=correlation,
        report_path=report_filename,
    )
    db.add(inv)
    db.commit()
    db.refresh(inv)

    # Chain of custody: INVESTIGATED
    coc = ChainOfCustody(evidence_id=ev.id, action="INVESTIGATED",
                         actor=ev.submitted_by,
                         detail=f"Risk: {risk['level']} ({risk['score']}/100)")
    db.add(coc)
    coc2 = ChainOfCustody(evidence_id=ev.id, action="REPORT_GENERATED",
                          actor="system", detail=report_filename)
    db.add(coc2)
    db.commit()

    return {
        "investigation_id": inv.id,
        "evidence_id": ev.id,
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "finding_count": len(findings),
        "ioc_count": sum(len(v) for v in iocs.values()),
        "timeline_count": len(timeline),
        "correlated_cases": len(correlation["correlated_cases"]),
        "report_url": f"/reports/{report_filename}",
    }

@app.get("/investigation/{ev_id}", tags=["Investigation"])
def get_investigation(ev_id: int, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.evidence_id == ev_id).first()
    if not inv:
        raise HTTPException(404, "No investigation for this evidence")
    return {
        "id": inv.id,
        "evidence_id": inv.evidence_id,
        "risk_score": inv.risk_score,
        "risk_level": inv.risk_level,
        "findings": inv.findings,
        "timeline": inv.timeline,
        "iocs": inv.iocs,
        "correlation": inv.correlation,
        "report_url": f"/reports/{inv.report_path}" if inv.report_path else None,
        "created_at": inv.created_at.isoformat(),
    }

@app.get("/investigations", tags=["Investigation"])
def list_investigations(db: Session = Depends(get_db)):
    invs = db.query(Investigation).order_by(Investigation.created_at.desc()).all()
    return [{"id": i.id, "evidence_id": i.evidence_id, "risk_score": i.risk_score,
             "risk_level": i.risk_level, "created_at": i.created_at.isoformat(),
             "report_url": f"/reports/{i.report_path}" if i.report_path else None} for i in invs]


# ── Chain of Custody ──────────────────────────────────────────────────────────
@app.get("/custody/{ev_id}", tags=["Chain of Custody"])
def get_custody(ev_id: int, db: Session = Depends(get_db)):
    entries = db.query(ChainOfCustody).filter(
        ChainOfCustody.evidence_id == ev_id
    ).order_by(ChainOfCustody.timestamp.asc()).all()
    return [{"id": e.id, "action": e.action, "actor": e.actor,
             "detail": e.detail, "timestamp": e.timestamp.isoformat()} for e in entries]

@app.get("/custody", tags=["Chain of Custody"])
def get_all_custody(db: Session = Depends(get_db)):
    entries = db.query(ChainOfCustody).order_by(ChainOfCustody.timestamp.desc()).limit(200).all()
    return [{"id": e.id, "evidence_id": e.evidence_id, "action": e.action,
             "actor": e.actor, "detail": e.detail,
             "timestamp": e.timestamp.isoformat()} for e in entries]


# ── Report Download ───────────────────────────────────────────────────────────
@app.get("/reports/{filename}", tags=["Reports"])
def download_report(filename: str):
    path = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(path):
        raise HTTPException(404, "Report not found")
    return FileResponse(path, media_type="application/pdf", filename=filename)


# ── Static frontend ───────────────────────────────────────────────────────────
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="static")
