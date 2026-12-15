# Build Linux static executables first with `make image`; the regular `build`
# target remains native so local CLI tools can run on the host.
FROM scratch
COPY --chmod=0555 bin/image/k8g /k8g
COPY --chmod=0555 bin/image/k8g-operator /k8g-operator
USER 65532:65532
ENTRYPOINT ["/k8g"]
CMD ["--help"]
