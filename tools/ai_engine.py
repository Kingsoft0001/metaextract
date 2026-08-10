import os
import re
from typing import Dict, Any
from dotenv import load_dotenv

try:
    from google import genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False

def get_gemini_response(prompt: str, api_key: str) -> str:
    if not GENAI_AVAILABLE:
        return "Hey bro, `google-genai` library missing. Run `pip install google-genai`."

    try:
        client = genai.Client(api_key=api_key)
        system_instruction = (
            "You are CyberSentinel AI Agent, an expert cybersecurity and software engineering assistant. "
            "Respond in a friendly, helpful Hinglish/English conversational pair-programmer style ('Hey bro!...'). "
            "Provide clear Markdown explanations, structured bullet points, and clean, secure code snippets."
        )

        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt,
            config={"system_instruction": system_instruction}
        )
        return response.text
    except Exception as e:
        return f"Hey bro, Gemini API call error: {str(e)}. Please check if your API key is correct!"

def generate_ai_response(prompt: str, custom_api_key: str = None) -> Dict[str, Any]:
    # Always reload .env so any new key saved in .env is read instantly
    load_dotenv(override=True)

    api_key = custom_api_key if (custom_api_key and custom_api_key.strip()) else os.environ.get("GEMINI_API_KEY", "")

    # Clean placeholder strings
    if api_key and api_key != "YOUR_GEMINI_API_KEY_HERE":
        ai_reply = get_gemini_response(prompt, api_key.strip())
        return {
            "query": prompt,
            "response": ai_reply,
            "agent": "Real Live Gemini 2.5 Flash Model 🚀"
        }

    return {
        "query": prompt,
        "response": "Hey bro! GEMINI_API_KEY `.env` me ya top UI box me set nahi mili. Apni key paste karo!",
        "agent": "CyberSentinel Local Engine"
    }
