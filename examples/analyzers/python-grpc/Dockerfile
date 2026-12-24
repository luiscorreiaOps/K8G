# Build from the repository root so the protocol definition is available:
#   docker build -f examples/analyzers/python-grpc/Dockerfile -t owner-label-analyzer .
FROM python:3.13.13-slim@sha256:aa938a849bcb82dce8f49480f056ab82bf5c1c3ebc294f0430f37b6820e7f286
WORKDIR /app
COPY examples/analyzers/python-grpc/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY proto/ /tmp/proto/
RUN python -m grpc_tools.protoc -I /tmp/proto --python_out=. --grpc_python_out=. \
      /tmp/proto/k8g/analyzer/v1alpha1/analyzer.proto \
 && touch k8g/__init__.py k8g/analyzer/__init__.py k8g/analyzer/v1alpha1/__init__.py \
 && rm -rf /tmp/proto
COPY examples/analyzers/python-grpc/server.py .
# Not root. The chart runs each analyzer as its own UID in group 65532,
# K8G's group, and the server makes its socket 0660 so K8G can connect.
USER 65540:65532
ENTRYPOINT ["python", "-s", "/app/server.py"]
