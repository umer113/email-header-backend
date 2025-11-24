from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
import os
import json
from typing import Optional
import uvicorn

# load .env
from dotenv import load_dotenv
load_dotenv()

# ---- SCOPES (identity + headers-only) ----
SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/gmail.metadata",  # headers only (no body)
]

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
GOOGLE_REDIRECT_URI = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:8000/auth/google/callback")
STREAMLIT_URL = os.getenv("STREAMLIT_URL", "http://localhost:8501")

if not (GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET):
    raise RuntimeError("Missing env vars. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET in .env")

def flow_obj() -> Flow:
    """Create an OAuth Flow object from env settings."""
    return Flow.from_client_config(
        {
            "web": {
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": [GOOGLE_REDIRECT_URI],
            }
        },
        scopes=SCOPES,
    )

app = FastAPI(title="Gmail OAuth Backend for Phishing Detection")

# Store credentials temporarily (in production, use proper session management)
user_credentials = {}

@app.get("/")
def home():
    return {"ok": True, "message": "Gmail OAuth Backend Running", "auth_url": "/auth/google"}

@app.get("/auth/google")
def auth_google():
    """Initiate OAuth flow"""
    f = flow_obj()
    f.redirect_uri = GOOGLE_REDIRECT_URI
    # offline => refresh_token; prompt=consent => force prompt so refresh_token is returned reliably
    url, state = f.authorization_url(
        access_type="offline",
        include_granted_scopes="true",
        prompt="consent",
    )
    return RedirectResponse(url)

@app.get("/auth/google/callback")
def auth_google_cb(code: str | None = None, state: str | None = None, error: str | None = None):
    """Handle OAuth callback"""
    if error:
        return HTMLResponse(f"""
        <html>
            <head><title>Authentication Error</title></head>
            <body style="font-family: Arial, sans-serif; text-align: center; padding: 50px;">
                <h1 style="color: #dc3545;">❌ Authentication Failed</h1>
                <p>Error: {error}</p>
                <p><a href="{STREAMLIT_URL}" style="color: #007bff;">Return to App</a></p>
            </body>
        </html>
        """)
    
    if not code:
        return HTMLResponse("""
        <html>
            <head><title>Authentication Error</title></head>
            <body style="font-family: Arial, sans-serif; text-align: center; padding: 50px;">
                <h1 style="color: #dc3545;">❌ Authentication Failed</h1>
                <p>Missing authorization code. Please try again.</p>
                <p><a href="/auth/google" style="color: #007bff;">Try Again</a></p>
            </body>
        </html>
        """)

    # Exchange code for tokens
    f = flow_obj()
    f.redirect_uri = GOOGLE_REDIRECT_URI
    try:
        f.fetch_token(code=code)
    except Exception as e:
        return HTMLResponse(f"""
        <html>
            <head><title>Authentication Error</title></head>
            <body style="font-family: Arial, sans-serif; text-align: center; padding: 50px;">
                <h1 style="color: #dc3545;">❌ OAuth Error</h1>
                <p>Failed to exchange authorization code: {str(e)}</p>
                <p><a href="/auth/google" style="color: #007bff;">Try Again</a></p>
            </body>
        </html>
        """)

    creds = f.credentials
    
    # Store credentials (use session ID in production)
    user_id = "default_user"  # In production, use proper user identification
    user_credentials[user_id] = creds

    # Redirect back to Streamlit with success parameter
# Redirect back to Streamlit with a short visible success page first
    return HTMLResponse(f"""
    <html>
    <head>
        <title>Authentication Successful</title>
        <!-- Wait ~2 seconds, then go to Streamlit -->
        <meta http-equiv="refresh" content="2; url={STREAMLIT_URL}?authenticated=true">
    </head>
    <body style="font-family: Arial, sans-serif; text-align: center; padding: 50px;">
        <h1 style="color: #28a745;">✅ Authentication Successful!</h1>
        <p>You’ll be redirected in about 2 seconds…</p>
        <p>If not, <a href="{STREAMLIT_URL}?authenticated=true">click here</a></p>
    </body>
    </html>
    """)


@app.get("/gmail/emails")
def get_gmail_emails(user_id: str = "default_user", max_results: int =  2):
    """Fetch Gmail emails for authenticated user"""
    if user_id not in user_credentials:
        raise HTTPException(400, "User not authenticated. Please authenticate first.")

    creds = user_credentials[user_id]
    
    try:
        # Build Gmail service
        service = build("gmail", "v1", credentials=creds, cache_discovery=False)

        # 1) Get message IDs from INBOX
        resp = service.users().messages().list(
            userId="me",
            labelIds=["INBOX"],
            maxResults=max_results
        ).execute()
        
        message_ids = [m["id"] for m in resp.get("messages", [])]

        if not message_ids:
            return JSONResponse({"count": 0, "emails": []})

        # 2) Batch fetch metadata
        metas: list[dict] = []

        def _callback(request_id, response, exception):
            if response:
                metas.append(response)
            if exception:
                print(f"Batch request error: {exception}")

        batch = service.new_batch_http_request(callback=_callback)
        for mid in message_ids:
            batch.add(
                service.users().messages().get(
                    userId="me",
                    id=mid,
                    format="metadata",
                    metadataHeaders=[
                        "From", "To", "Subject", "Date", "Message-Id",
                        "Reply-To", "Return-Path", "Received",
                        "Authentication-Results", "List-Id", "X-Spam-Score",
                        "X-Spam-Status", "Received-SPF"
                    ],
                )
            )
        batch.execute()

        # 3) Extract headers and authentication results
        def extract_email_data(message: dict) -> dict:
            headers = {h["name"]: h["value"] for h in message.get("payload", {}).get("headers", [])}
            
            # Extract authentication results
            auth_results = headers.get("Authentication-Results", "") or ""
            
            def get_header(name): 
                return headers.get(name, "")
            
            def extract_auth_status(auth_string, protocol):
                """Extract pass/fail status for SPF, DKIM, DMARC"""
                if f"{protocol}=pass" in auth_string.lower():
                    return "pass"
                elif f"{protocol}=fail" in auth_string.lower():
                    return "fail"
                elif f"{protocol}=neutral" in auth_string.lower():
                    return "neutral"
                elif f"{protocol}=softfail" in auth_string.lower():
                    return "softfail"
                else:
                    return "n/a"
            
            return {
                "id": message.get("id"),
                "thread_id": message.get("threadId"),
                "date": get_header("Date"),
                "from": get_header("From"),
                "to": get_header("To"),
                "subject": get_header("Subject"),
                "reply_to": get_header("Reply-To"),
                "return_path": get_header("Return-Path"),
                "message_id": get_header("Message-Id"),
                "received": get_header("Received"),
                "list_id": get_header("List-Id"),
                "spf": extract_auth_status(auth_results, "spf"),
                "dkim": extract_auth_status(auth_results, "dkim"),
                "dmarc": extract_auth_status(auth_results, "dmarc"),
                "spam_score": get_header("X-Spam-Score"),
                "spam_status": get_header("X-Spam-Status"),
                "received_spf": get_header("Received-SPF"),
                "auth_results_raw": auth_results,
            }

        emails = [extract_email_data(meta) for meta in metas]
        
        return JSONResponse({
            "count": len(emails), 
            "emails": emails,
            "user_authenticated": True
        })

    except Exception as e:
        raise HTTPException(500, f"Failed to fetch emails: {str(e)}")

@app.get("/auth/status")
def auth_status(user_id: str = "default_user"):
    """Check if user is authenticated"""
    is_authenticated = user_id in user_credentials
    return JSONResponse({
        "authenticated": is_authenticated,
        "user_id": user_id if is_authenticated else None
    })

@app.post("/auth/logout")
def logout(user_id: str = "default_user"):
    """Logout user and clear credentials"""
    if user_id in user_credentials:
        del user_credentials[user_id]
    return JSONResponse({"message": "Logged out successfully"})

@app.get("/health")
def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "gmail-oauth-backend"}

# CORS middleware for development
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],  # Streamlit default ports
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if __name__ == "__main__":
    uvicorn.run(
        "main:app", 
        host="0.0.0.0", 
        port=8000, 
        reload=True,
        log_level="info"
    )
