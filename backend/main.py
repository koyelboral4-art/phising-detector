import os
import re
import requests
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from google import genai

app = FastAPI()

# Enable CORS for frontend access
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Gemini Client
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "YOUR_GEMINI_API_KEY")
client = genai.Client(api_key=GEMINI_API_KEY)

class ScanRequest(BaseModel):
    url: str
    text_content: str = ""

def analyze_url_heuristics(url: str):
    flags = []
    score = 0
    
    # Check for IP address in URL
    if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        flags.append("Uses raw IP address instead of domain name")
        score += 30
        
    # Check for suspicious keywords
    suspicious_keywords = ['login', 'verify', 'update', 'account', 'banking', 'secure', 'free', 'bonus']
    if any(keyword in url.lower() for keyword in suspicious_keywords):
        flags.append("Contains high-risk security keywords")
        score += 20
        
    # Check URL length
    if len(url) > 75:
        flags.append("Unusually long URL structure")
        score += 15

    # Check for @ symbol (used to confuse browsers)
    if "@" in url:
        flags.append("Contains '@' symbol (potential credential redirection)")
        score += 25

    return score, flags

@app.post("/api/scan")
async def scan_phishing(request: ScanRequest):
    if not request.url and not request.text_content:
        raise HTTPException(status_code=400, detail="Provide a URL or text to scan.")

    # Step 1: Run Heuristic Analysis
    heuristic_score, heuristic_flags = analyze_url_heuristics(request.url)

    # Step 2: AI Intent Analysis using Gemini
    prompt = f"""
    You are a Cybersecurity Expert. Analyze the following inputs for phishing risk, spoofing, or social engineering:
    Target URL: {request.url}
    Associated Text/Email Body: {request.text_content}

    Provide your response strictly in the following format:
    RISK_SCORE: <number between 0 and 100>
    REASONS:
    - <reason 1>
    - <reason 2>
    SUMMARY: <a 1-2 sentence overview>
    """

    try:
        response = client.models.generate_content(
            model='gemini-2.5-flash',
            contents=prompt,
        )
        ai_output = response.text
    except Exception as e:
        ai_output = "RISK_SCORE: 50\nREASONS:\n- AI analysis unavailable\nSUMMARY: Fallback to basic heuristics."

    # Simple parsing of AI response
    ai_score = 50
    reasons = []
    summary = "Analysis complete."

    score_match = re.search(r'RISK_SCORE:\s*(\d+)', ai_output)
    if score_match:
        ai_score = int(score_match.group(1))

    reasons_match = re.findall(r'-\s*(.*)', ai_output)
    if reasons_match:
        reasons = reasons_match

    # Combine Heuristic + AI Scores
    final_score = min(100, int((heuristic_score * 0.4) + (ai_score * 0.6)))
    all_reasons = list(set(heuristic_flags + reasons))

    status = "SAFE"
    if final_score > 70:
        status = "HIGH RISK"
    elif final_score > 35:
        status = "SUSPICIOUS"

    return {
        "status": status,
        "risk_score": final_score,
        "reasons": all_reasons,
        "summary": ai_output.split("SUMMARY:")[-1].strip() if "SUMMARY:" in ai_output else "Analysis generated."
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
