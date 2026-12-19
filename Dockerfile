FROM eclipse-temurin:27-jre@sha256:e75a6c838b4ae25e225bd1c3d9cec1e705a2f451ab766b14315b93882623267d

LABEL org.opencontainers.image.source="https://github.com/Neglecton/overlight"

RUN install -d -o 0 -g 0 -m 0755 /opt/overlight \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/overlight

COPY --chown=0:0 --chmod=0444 target/overlight.jar /opt/overlight/overlight.jar

WORKDIR /var/lib/overlight
VOLUME ["/var/lib/overlight"]
USER 10001:10001

EXPOSE 8088 80 443

ENTRYPOINT ["java", "-XX:+ExitOnOutOfMemoryError", "-jar", "/opt/overlight/overlight.jar", "--no-watch", "--host", "0.0.0.0", "--port", "8088", "--data", "/var/lib/overlight"]
