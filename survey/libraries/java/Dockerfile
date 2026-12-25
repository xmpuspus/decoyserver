FROM maven:3-eclipse-temurin-21
WORKDIR /app
COPY pom.xml .
RUN mvn -q -B dependency:copy-dependencies -DoutputDirectory=/app/lib
COPY Client.java .
RUN javac -cp 'lib/*' Client.java
ENTRYPOINT ["java", "-cp", "/app:/app/lib/*", "Client"]
