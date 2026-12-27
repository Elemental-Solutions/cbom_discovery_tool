# CBOMkit-action 2.4.0 with a newer sonar-cryptography library.
#
# Why: the official image ghcr.io/cbomkit/cbomkit-action:v2.4.0 ships
# sonar-cryptography 1.8.0. Version 2.x finds much more in real Java code
# (for example 0 versus 11 crypto assets in Keycloak). Both are Apache 2.0.
# Built once from pinned source tags, checked against their commit hashes;
# Docker caches the result.
ARG SONAR_CRYPTO_VERSION=2.0.2
ARG SONAR_CRYPTO_COMMIT=806585395d234871f64f449867bb634bf235af2d
ARG CBOMKIT_ACTION_VERSION=v2.4.0
ARG CBOMKIT_ACTION_COMMIT=17adf71b991c3a3c7634f1050749430c2c665608

FROM maven:3.9-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS build
ARG SONAR_CRYPTO_VERSION
ARG SONAR_CRYPTO_COMMIT
ARG CBOMKIT_ACTION_VERSION
ARG CBOMKIT_ACTION_COMMIT
RUN apt-get update -q && apt-get install -yq --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git clone -q --depth 1 --branch "$SONAR_CRYPTO_VERSION" https://github.com/cbomkit/sonar-cryptography.git \
 && cd sonar-cryptography \
 && test "$(git rev-parse HEAD)" = "$SONAR_CRYPTO_COMMIT" \
 && mvn -q -B -P sonar-cryptography-lib install -pl sonar-cryptography-lib -am -Dmaven.test.skip=true -Dmaven.javadoc.skip=true -Dspotless.skip=true -Dlicense.skip=true
RUN git clone -q --depth 1 --branch "$CBOMKIT_ACTION_VERSION" https://github.com/cbomkit/cbomkit-action.git \
 && cd cbomkit-action \
 && test "$(git rev-parse HEAD)" = "$CBOMKIT_ACTION_COMMIT" \
 && mvn -q -B package -Dsonar-cryptography-lib.version="$SONAR_CRYPTO_VERSION" -Dmaven.test.skip=true -Dspotless.skip=true \
 && cp target/CBOMkit-action.jar /src/CBOMkit-action.jar

FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
COPY --from=build /src/CBOMkit-action.jar /cbomkit-action/CBOMkit-action.jar
COPY --from=build /src/cbomkit-action/src/main/resources/java/scan/ /cbomkit-action/java/scan/
ENV CBOMKIT_JAVA_JAR_DIR="/cbomkit-action/java/scan"
WORKDIR /
CMD ["java", "-Xmx4g", "-jar", "/cbomkit-action/CBOMkit-action.jar"]
