# syntax=docker/dockerfile:1.7
# Independent PAdES validator (EU DSS 6.5.1). Build: docker build -t cyberaudit-validator:local apps/validator
FROM maven:3.9.11-eclipse-temurin-21@sha256:6fdc855a6ed81d288ca7ca37ac6ff5e9308b612485c0801d70b25a858c83d237 AS build
WORKDIR /src
COPY pom.xml .
RUN --mount=type=cache,target=/root/.m2 mvn -q -B dependency:go-offline
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn -q -B -o package && \
    sha256sum target/cyberaudit-validator.jar

FROM scratch
COPY --from=build /src/target/cyberaudit-validator.jar /opt/cyberaudit-validator/lib/cyberaudit-validator.jar
COPY bin/cyberaudit-validator /opt/cyberaudit-validator/bin/cyberaudit-validator
