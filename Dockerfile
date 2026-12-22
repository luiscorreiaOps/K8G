# Copies prebuilt static Linux binaries from bin/image; `make image` builds
# them and then the image.
FROM scratch
COPY bin/image/k8g /k8g
COPY bin/image/k8g-operator /k8g-operator
USER 65532:65532
ENTRYPOINT ["/k8g"]
CMD ["--help"]
