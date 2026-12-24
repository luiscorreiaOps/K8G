"""Example gRPC external analyzer: flags Deployments without an "owner"
label. It listens on a Unix socket that K8G reaches through an emptyDir
shared only with K8G (see the chart's externalAnalyzers values).

The stubs (analyzer_pb2, analyzer_pb2_grpc) are generated from
proto/k8g/analyzer/v1alpha1/analyzer.proto at image build time.
"""
import os
import signal
import sys
from concurrent import futures

import grpc

from k8g.analyzer.v1alpha1 import analyzer_pb2 as pb
from k8g.analyzer.v1alpha1 import analyzer_pb2_grpc as pb_grpc

SOCKET = os.environ.get("ANALYZER_SOCKET", "/var/run/k8g-analyzers/owner-label/owner-label.sock")
OWNER_LABEL = "owner"


class OwnerLabel(pb_grpc.AnalyzerServicer):
    def Describe(self, request, context):
        return pb.DescribeResponse(
            protocol_versions=["v1alpha1"],
            name="owner-label",
            version="0.1.0",
            description="Deployments without an owner label",
            kinds=[pb.ResourceKind(group="apps", kind="Deployment")],
            label_keys=[OWNER_LABEL],
            max_findings=100,
        )

    def Analyze(self, request, context):
        findings = []
        for obj in request.objects:
            # K8G reports which declared label keys are present; label
            # values stay hashed.
            if OWNER_LABEL in obj.label_keys_present:
                continue
            findings.append(pb.Finding(
                rule_id="deployment-missing-owner",
                severity=pb.SEVERITY_WARNING,
                confidence=pb.CONFIDENCE_HIGH,
                resource=obj.ref,
                explanation="Deployment has no owner label, so alerts about it cannot be routed to a team.",
                next_steps=["Add an owner label to the Deployment (and its Pod template) naming the responsible team."],
            ))
        return pb.AnalyzeResponse(status=pb.STATUS_OK, findings=findings)


def main():
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=2),
        options=[("grpc.max_receive_message_length", 16 << 20), ("grpc.max_send_message_length", 1 << 20)],
    )
    pb_grpc.add_AnalyzerServicer_to_server(OwnerLabel(), server)
    server.add_insecure_port("unix://" + SOCKET)
    server.start()
    # K8G runs as another UID in the same group: let the group connect, and
    # nobody else.
    os.chmod(SOCKET, 0o660)
    signal.signal(signal.SIGTERM, lambda *_: server.stop(5))
    print("listening on unix://" + SOCKET, file=sys.stderr, flush=True)
    server.wait_for_termination()


if __name__ == "__main__":
    main()
