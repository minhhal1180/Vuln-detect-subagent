# Memory-safety VERIFIER service — POST /verify, /triage.
#
# The verifier path is STDLIB-ONLY (the model is served separately via a vLLM OpenAI endpoint), so
# the default image carries no Python deps. `git` (repo_handle blobless CVE-repo clone) and
# `ripgrep` (cpp_symbol fast symbol resolution) improve cross-function context; both degrade
# gracefully if a call cannot use them.
#
# Build:  docker build -t memsafe-verifier .
#         docker build -t memsafe-verifier --build-arg INSTALL_AGENT=1 .   # + the AutoGen/Mem0 agent loop
# Run:    docker run --rm -p 8731:8731 -e VLLM_BASE_URL=http://host.docker.internal:8000/v1 memsafe-verifier
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends git ripgrep \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Optional: install the full AutoGen + Mem0 agent loop (heavy — pulls torch via sentence-transformers).
# Off by default; enable with --build-arg INSTALL_AGENT=1 to run `python -m agent.run ...` in the container.
ARG INSTALL_AGENT=0
COPY agent/requirements.txt agent/requirements.txt
RUN if [ "$INSTALL_AGENT" = "1" ]; then pip install --no-cache-dir -r agent/requirements.txt; fi

# The framework. Layout preserved so prompts.py resolves the persona at data_cleaning/oldfamily_sysprompts.json
# and the service's sys.path bootstrap finds agent/ + cpp_symbol.
COPY cpp_symbol.py ./
COPY agent/ agent/
COPY service/ service/
COPY data_cleaning/oldfamily_sysprompts.json data_cleaning/oldfamily_sysprompts.json

ENV VLLM_BASE_URL=http://host.docker.internal:8000/v1 \
    SERVED_MODEL=v7.1 \
    VERIFIER_HOST=0.0.0.0 \
    VERIFIER_PORT=8731 \
    PYTHONUNBUFFERED=1

# run unprivileged
RUN useradd -m app && chown -R app /app
USER app

EXPOSE 8731
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import os,urllib.request,json; \
u='http://127.0.0.1:'+os.getenv('VERIFIER_PORT','8731')+'/verify'; \
b=json.dumps({'code':'void f(int*p){free(p); p[0]=1;}'}).encode(); \
r=urllib.request.urlopen(urllib.request.Request(u,data=b,headers={'Content-Type':'application/json'}),timeout=4); \
exit(0 if json.loads(r.read())['verdict']=='confident-vulnerable' else 1)"

CMD ["python", "service/verifier_app.py", "--serve"]
