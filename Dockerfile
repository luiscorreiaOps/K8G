# Build the static executable first with make build (the KTO repository uses
# the same explicit binary-build-before-image pattern).
FROM scratch
COPY --chmod=0555 bin/k8g /k8g
COPY --chmod=0555 bin/k8g-operator /k8g-operator
USER 65532:65532
ENTRYPOINT ["/k8g"]
CMD ["--help"]
