# =========================
# Build stage
# =========================
FROM gradle:8.14.3-jdk21 AS build

WORKDIR /home/gradle/src

COPY build.gradle settings.gradle gradlew gradle/ ./
RUN gradle dependencies --no-daemon || true

COPY . .
RUN gradle build --no-daemon -x test


# =========================
# Runtime stage
# =========================
FROM eclipse-temurin:21-jre-jammy

# Create non-root user
RUN useradd -ms /bin/bash easynoks

WORKDIR /home/easynoks

COPY --from=build /home/gradle/src/build/libs/auth-0.0.1-SNAPSHOT.jar app.jar

USER easynoks

# 🚀 JVM tuned for low RAM Spring Boot
ENV JAVA_OPTS="-Xms250m -Xmx350m -XX:+UseG1GC -XX:MaxGCPauseMillis=200 -XX:+ExitOnOutOfMemoryError -Djava.security.egd=file:/dev/./urandom"

CMD ["sh", "-c", "java $JAVA_OPTS -jar app.jar"]