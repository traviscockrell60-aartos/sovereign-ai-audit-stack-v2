import os
def load_config():
    return {"url": os.getenv("LOCAL_AI_URL", "http://127.0.0.1:8080/v1/chat/completions")}
