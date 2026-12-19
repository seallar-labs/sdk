# JVM SDK distribution

The JVM SDK source and the Java Spring Boot sample live in this GitHub repository. Users can install the SDK into their local Maven repository from a checkout.

From the `jvm/` directory, run the Java 17 build:

```sh
./mvnw -Pexamples clean verify
./mvnw -Prelease package
```

The first command builds and tests the SDK and Spring Boot sample together. The second builds the SDK binary, sources and API documentation archives in `sdk/target/`. The binary carries the license and attribution notices.

Use a versioned Git tag prefixed with `jvm-v` for JVM releases. The Node.js SDK keeps its npm versions and tags. Record the tenant acceptance scope of the candidate in release notes.
