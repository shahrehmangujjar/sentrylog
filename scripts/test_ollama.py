import sys as _sys
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parent.parent      # the project folder
_sys.path.insert(0, str(ROOT))
import sys, requests
from ai_analyzer import AIAnalyzer
from mock_data import all_mock_threats

# 1. Is the server up, and which models are installed?
try:
    tags = requests.get("http://localhost:11434/api/tags", timeout=5).json()
    models = [m["name"] for m in tags["models"]]
    print("Ollama is running. Models:", models)
except Exception as e:
    sys.exit(f"Ollama not reachable: {e}")

# 2. Run the analyzer with the model you pulled
model = sys.argv[1] if len(sys.argv) > 1 else models[0]
analyzer = AIAnalyzer(model=model)
for t in all_mock_threats():
    a = analyzer.analyze(t)
    print("\n", t.threat_id, "->", a.attack_classification)
    print(" source      :", a.source)
    print(" confidence  :", a.confidence)
    print(" verification:", a.verification.get("status"), a.verification.get("issues"))
    print(" explanation :", a.explanation)
    if a.fallback_reason:
        print(" FALLBACK REASON:", a.fallback_reason)
