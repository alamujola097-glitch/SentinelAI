import os
import json

from pathlib import Path
from dotenv import load_dotenv
from groq import Groq
from groq import APIConnectionError, APITimeoutError, RateLimitError


# Load environment variables from the project .env file.
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

# Groq model available on the Free plan.
GROQ_MODEL = "openai/gpt-oss-120b"


def get_groq_client():
    """Create a Groq client using the securely stored API key."""

    api_key = os.getenv("GROQ_API_KEY")

    if not api_key:
        raise ValueError(
            "GROQ_API_KEY is missing. Check your .env file."
        )

    return Groq(
        api_key=api_key,
        timeout=30.0,
        max_retries=2,
    )


def generate_ai_investigation_report(incident):
    """Generate an AI-powered investigation report for a security anomaly."""


    client = get_groq_client()

    incident_data = json.dumps(incident, indent=2, default=str)

    try:
        response = client.chat.completions.create(
            model=GROQ_MODEL,
            messages=[
                                              {
                    "role": "system",
                    "content": (
                        "You are SentinelAI, a cybersecurity incident "
                        "investigation assistant supporting defensive security operations. "

                        "Analyse only the evidence provided in the incident data. "
                        "Never invent timestamps, usernames, hostnames, IP addresses, "
                        "network details, or other facts. "

                        "EVIDENCE REQUIREMENTS: "
                        "Clearly separate directly observed evidence from hypotheses. "
                        "Identify missing information that prevents a firm conclusion. "
                        "Do not describe unusual activity as a confirmed attack "
                        "without sufficient supporting evidence. "
                        "Do not automatically classify multiple attempted usernames "
                        "as password spraying. Explain alternative possibilities. "

                        "ANOMALY SCORE REQUIREMENTS: "
                        "Do not describe Isolation Forest anomaly scores as confidence "
                        "percentages or probabilities. "
                        "Do not assume a negative anomaly score indicates attack severity. "

                        "RISK ASSESSMENT: "
                        "Explain the potential security impact based on available evidence. "
                        "Use HIGH, MEDIUM, or LOW risk only when justified. "
                        "Explain the reasoning behind the assessment. "

                        "INVESTIGATION REQUIREMENTS: "
                        "Provide practical, defensive investigation steps. "
                        "Prioritise steps according to their importance. "
                        "Recommend containment only when justified by findings. "
                        "State that containment decisions require human approval. "

                        "Use exactly these report sections: "
                        "1. Incident Summary "
                        "2. Observed Evidence "
                        "3. Potential Security Implications "
                        "4. Risk Assessment "
                        "5. Missing Evidence and Limitations "
                        "6. Investigation Steps "
                        "7. Recommended Actions."
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        "Analyse this security anomaly and produce "
                        "a structured investigation report with these "
                        "sections: Incident Summary, Observed Evidence, "
                        "Potential Security Implications, Investigation "
                        "Steps, and Recommended Actions.\n\n"
                        f"Incident data:\n{incident_data}"
                    ),
                },
            ],
        )

        return response.choices[0].message.content

    finally:
        client.close()

