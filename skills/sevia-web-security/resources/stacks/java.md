# Java & Spring Boot Security (`Spring Boot`, `Spring Security 6/7`, `JPA/Hibernate`, `Jackson`, `Tomcat`)

> Conditional stack pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (paired with `baselines.json`).

**Activation Condition:** Load this module **only** when the project contains Java backend code (`pom.xml`, `build.gradle*`, `.java` using Spring Boot, Jakarta EE, JPA/Hibernate, Jackson, or Tomcat). All exact minimum patched OpenJDK runtime baselines, Maven package versions, and advisories live exclusively in `baselines.json` (`ecosystems.java.runtime_baselines`, `ecosystems.java.packages`, and `ecosystems.java.advisories`).

## Patterns

### SpEL Injection & Public Spring Boot Actuator Exposure (`SEC-01`, `SEC-11`, `SEC-18`)

- **Tell:** Parsing untrusted strings with `SpelExpressionParser().parseExpression(userInput)` using the default `StandardEvaluationContext`, or setting `management.endpoints.web.exposure.include=*` (exposing `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, or `/actuator/jolokia`) on public interfaces.
- **Why:** `StandardEvaluationContext` permits arbitrary type instantiation (`T(java.lang.Runtime).getRuntime().exec(...)`) yielding immediate RCE (`SEC-01`), while public Actuator endpoints dump environment secrets, JWT signing keys, and full JVM heap memory (`SEC-11`).
- **Fix:** Never pass untrusted input as a SpEL expression string (bind user values as `#var` parameters inside `SimpleEvaluationContext.forReadOnlyDataBinding().build()` when expression evaluation is unavoidable), restrict Actuator exposure to `health` (or an internal management port behind admin authentication), and disable `/heapdump`/`/env` in production (`SEC-01`, `SEC-11`, `SEC-18`).

### Unsafe Java Deserialization & Jackson Polymorphic Typing (`SEC-01`, `SEC-04`, `SEC-12`)

- **Tell:** Calling `new ObjectInputStream(input).readObject()` on untrusted HTTP/queue bytes, calling `ObjectMapper.enableDefaultTyping()`, annotating fields with unconstrained `@JsonTypeInfo(use = Id.CLASS)` / `Id.MINIMAL_CLASS`, or running `jackson-databind` below `ecosystems.java.packages` in `baselines.json`.
- **Why:** Native Java deserialization and unrestricted Jackson polymorphic typing instantiate arbitrary classpath gadget chains for RCE (`SEC-01`, `SEC-04`), and unpatched `jackson-databind` versions suffer polymorphic validation bypasses and DoS flaws (see `baselines.json`).
- **Fix:** Replace `ObjectInputStream` with JSON/Protobuf (if legacy Java serialization is unavoidable, enforce a strict `ObjectInputFilter` class allowlist), never enable global default typing on untrusted JSON, use `BasicPolymorphicTypeValidator` pinned to an explicit base type and package prefix when polymorphism is required, and keep `jackson-databind` (`com.fasterxml.jackson.core` or Jackson 3 `tools.jackson.core`) >= `baselines.json` (`SEC-01`, `SEC-04`, `SEC-12`):
  ```java
  PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
      .allowIfBaseType(EventPayload.class)
      .allowIfSubType("com.example.app.dto.")
      .build();
  ObjectMapper mapper = JsonMapper.builder()
      .polymorphicTypeValidator(ptv)
      .build();
  ```

### XXE in Java XML Parsers (`SEC-01`)

- **Tell:** Creating `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, or `TransformerFactory` without disabling DOCTYPE declarations and external entities.
- **Why:** Default JDK XML parser configurations resolve external entities and DTDs, enabling local file read (`/etc/passwd`), SSRF, and Billion Laughs XML DoS (`SEC-01`).
- **Fix:** Explicitly harden every XML parser factory before parsing untrusted XML (`SEC-01`):
  ```java
  DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
  dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
  dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
  dbf.setXIncludeAware(false);
  dbf.setExpandEntityReferences(false);
  ```

### JPQL / HQL Injection, `JpaSort.unsafe()` & BOLA (`SEC-01`, `SEC-03`, `SEC-22`)

- **Tell:** Concatenating request parameters into `EntityManager.createQuery("SELECT u FROM User u WHERE u.name = '" + name + "'")`, `JdbcTemplate.query(...)`, or passing client-controlled sort strings into `JpaSort.unsafe(...)`; or querying `orderRepository.findById(id)` without scoping to the authenticated principal.
- **Why:** String concatenation in JPQL/HQL and raw fragments in `JpaSort.unsafe()` inject arbitrary query expressions (`SEC-01`, `SEC-22`), while primary-key-only repository lookups expose other users' records (`SEC-03`).
- **Fix:** Always bind values with named parameters (`:param`) or Spring Data derived/Criteria queries, map dynamic sort fields through an explicit Java `enum` allowlist (never pass raw user strings to `JpaSort.unsafe()`), and enforce ownership predicates (`findByIdAndUserId(id, principal.getUserId())`) (`SEC-01`, `SEC-03`, `SEC-22`).

### Spring Security 6/7 Authorization, `@EnableMethodSecurity` & Path Matching (`SEC-03`, `SEC-06`, `SEC-34`, `WEB-04`)

- **Tell:** Annotating service/controller methods with `@PreAuthorize` while forgetting `@EnableMethodSecurity`, placing broad `.requestMatchers("/api/**").permitAll()` rules ahead of narrower rules, relying on Apache Tomcat `RewriteValve` `[F]`/`[G]`/`[R]` rules as an access-control boundary, configuring `DataBinder.initDirectFieldAccess()` on untrusted list/array fields (`CVE-2026-123897`), blindly disabling `.csrf(csrf -> csrf.disable())` on cookie-authenticated apps, or running unpatched OpenJDK/Spring Boot/Security/WebMVC/Tomcat below `baselines.json`.
- **Why:** Spring Boot Starter Security does **not** activate method-level security by default — without `@EnableMethodSecurity`, `@PreAuthorize` annotations are silently ignored (`SEC-03`, `SEC-34`). Unpatched Apache Tomcat `RewriteValve` suffers CRITICAL **Execution After Redirect (`CWE-698`, `CVE-2026-118028`, CVSS 9.1)** where `[F]`/`[G]`/`[R]` termination/redirect rules emit a response code without halting downstream servlet execution, bypassing path-based access blocks; unpatched Spring Framework/Security lines expose `DataBinder.initDirectFieldAccess()` auto-growing heap DoS (`CVE-2026-123897`), non-atomic OAuth2 auth-code/refresh-token concurrent redemption races (`CVE-2026-59402`, `CVE-2026-59421`), and `EndpointRequest`/`PathRequest` trailing-slash & Jersey/Actuator authorization bypasses (`CVE-2026-59414`, `CVE-2026-22731`), while unpatched OpenJDK runtimes suffer **Java4Shell** AVX-512 Base64 heap overflow RCE (`CVE-2026-114938`; temporary mitigation `-XX:-UseBASE64Intrinsics`) (`SEC-03`, `SEC-06`, `SEC-12`, `SEC-27`).
- **Fix:** Enable `@EnableMethodSecurity`, order `authorizeHttpRequests` from most-specific to least-specific ending in `.anyRequest().authenticated()` (or `.denyAll()`), never treat Tomcat `RewriteValve` rules as an authorization boundary (enforce auth inside `SecurityFilterChain` and service methods), avoid `initDirectFieldAccess()` on untrusted collection fields (or restrict allowed fields), keep CSRF protection active for cookie-based sessions, and upgrade OpenJDK and Spring Boot/Security/WebMVC/Tomcat to `baselines.json` (migrate off OSS-EOL Spring lines such as Spring Security 6.5.x where fixes like `CVE-2026-59276` are commercial-only) (`SEC-03`, `SEC-12`, `SEC-34`, `WEB-04`):
  ```java
  @Configuration
  @EnableWebSecurity
  @EnableMethodSecurity
  public class SecurityConfig {
      @Bean
      SecurityFilterChain apiFilterChain(HttpSecurity http) throws Exception {
          return http
              .authorizeHttpRequests(auth -> auth
                  .requestMatchers("/actuator/health").permitAll()
                  .requestMatchers("/api/admin/**").hasRole("ADMIN")
                  .anyRequest().authenticated()
              )
              .build();
      }
  }
  ```

### JNDI / LDAP Injection, Disabled TLS & Process Execution (`SEC-01`, `SEC-08`)

- **Tell:** Passing untrusted input to `InitialContext.lookup(input)`, unescaped LDAP filters, `Runtime.getRuntime().exec(cmdString)`, custom `X509TrustManager` with empty `checkServerTrusted()`, or `HostnameVerifier` returning `true`.
- **Why:** Untrusted JNDI lookups load remote classes for RCE, string-form `Runtime.exec` splits arguments unpredictably, and permissive trust managers completely disable TLS verification (`SEC-01`, `SEC-08`).
- **Fix:** Never pass untrusted input into JNDI lookups, escape LDAP filter values per RFC 4515, invoke subprocesses with `new ProcessBuilder(List.of(bin, "--", arg))` (no shell), keep default JVM TLS validation intact, validate resolved IPs against private/metadata CIDRs on outbound `HttpClient`/`RestClient`/`WebClient`, and never forward stored API keys to caller-supplied URLs (`SEC-01`, `SEC-08`).

### Zip Slip in `ZipInputStream` & Deterministic Dependency Locking (`SEC-09`, `SEC-12`, `SEC-32`)

- **Tell:** Extracting archive entries via `new File(destDir, entry.getName())` without canonical prefix verification, or building Gradle/Maven releases without locked transitive versions or CVE auditing.
- **Why:** Crafted archive entries (`../../WEB-INF/classes/...`) overwrite executable classes or configs (**Zip Slip**, `SEC-09`), and floating transitive versions pull vulnerable Tomcat/Jackson/Spring artifacts (`SEC-12`, `SEC-32`).
- **Fix:** Canonicalize every archive target (`realDest` prefix check), enforce Gradle `dependencyLocking { lockAllConfigurations() }` (or Maven Enforcer + pinned BOMs), and run OWASP `dependency-check` against `baselines.json` (`SEC-09`, `SEC-12`, `SEC-32`):
  ```java
  Path realDest = destDir.toRealPath();
  long totalBytes = 0;
  final long maxTotalBytes = 50L * 1024 * 1024;
  byte[] buf = new byte[8192];
  for (ZipEntry entry; (entry = zis.getNextEntry()) != null; ) {
      Path target = realDest.resolve(entry.getName()).normalize();
      if (!target.startsWith(realDest)) {
          throw new SecurityException("Zip Slip blocked: " + entry.getName());
      }
      // Walk existing path segments BEFORE creating any directory to reject pre-existing symlinks
      Path cur = realDest;
      for (Path part : realDest.relativize(target)) {
          if (part.toString().isEmpty()) continue;
          cur = cur.resolve(part);
          if (Files.isSymbolicLink(cur)) {
              throw new SecurityException("Symlink escape blocked: " + entry.getName());
          }
          if (Files.exists(cur, LinkOption.NOFOLLOW_LINKS) && !cur.toRealPath().startsWith(realDest)) {
              throw new SecurityException("Symlink escape blocked: " + entry.getName());
          }
      }
      if (entry.isDirectory()) {
          Files.createDirectories(target);
          continue;
      }
      if (target.equals(realDest)) {
          throw new SecurityException("Invalid root file entry: " + entry.getName());
      }
      Files.createDirectories(target.getParent());
      if (!target.getParent().toRealPath().startsWith(realDest)) {
          throw new SecurityException("Symlink escape blocked: " + entry.getName());
      }
      try (OutputStream out = Files.newOutputStream(target, StandardOpenOption.CREATE_NEW)) {
          for (int n; (n = zis.read(buf)) != -1; ) {
              totalBytes += n;
              if (totalBytes > maxTotalBytes) {
                  throw new SecurityException("Archive exceeds decompression cap");
              }
              out.write(buf, 0, n);
          }
      }
  }
  ```

## Java & Spring Security Checklist

- [ ] No untrusted strings reach `SpelExpressionParser` (`SimpleEvaluationContext` if unavoidable) and Actuator only exposes `health` publicly (`SEC-01`, `SEC-11`).
- [ ] No `ObjectInputStream` on untrusted bytes, no `enableDefaultTyping()`, and Jackson polymorphic types use `BasicPolymorphicTypeValidator` (`SEC-01`, `SEC-04`).
- [ ] XML parser factories (`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`) disable DTDs and external entities (`SEC-01`).
- [ ] JPQL/SQL uses named parameters, dynamic sorting uses an enum allowlist (no untrusted `JpaSort.unsafe()`), and repository queries enforce owner/tenant scope (`SEC-01`, `SEC-03`, `SEC-22`).
- [ ] `@EnableMethodSecurity` is present when using `@PreAuthorize`, `authorizeHttpRequests` ends with `.authenticated()`/`.denyAll()`, and cookie sessions keep CSRF enabled (`SEC-03`, `SEC-34`, `WEB-04`).
- [ ] No untrusted JNDI lookups, no empty `X509TrustManager`, `ProcessBuilder` uses arg lists with `--`, and `ZipInputStream` blocks Zip Slip (`SEC-01`, `SEC-08`, `SEC-09`).
- [ ] OpenJDK runtimes and Spring Boot/Security/WebMVC, Tomcat, and Jackson meet `ecosystems.java` (`runtime_baselines` & `packages`) in `baselines.json` and pass `dependency-check` (`SEC-12`, `SEC-32`).
