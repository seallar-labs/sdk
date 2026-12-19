package com.seallar.examples.pilot;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Iterator;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;

import com.seallar.sdk.DpopProofProvider;
import com.seallar.sdk.OAuthToken;
import com.seallar.sdk.SeallarClient;
import com.seallar.sdk.SeallarException;
import com.seallar.sdk.SigningResult;
import com.seallar.sdk.SubmissionUncertainException;
import com.seallar.sdk.WithdrawalIntent;

import org.springframework.boot.Banner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.Environment;

@SpringBootApplication
public class WithdrawalPilotApplication {
    private static final String USAGE = """
            Usage:
              challenge REQUEST_ID KEY_ID ORIGINAL_FILE
              submit    REQUEST_ID KEY_ID ORIGINAL_FILE APPROVAL_FILE
              status    REQUEST_ID KEY_ID ORIGINAL_FILE
            """;

    public static void main(String[] args) {
        if (args.length == 1 && args[0].equals("--help")) {
            System.out.print(USAGE);
            return;
        }
        if (!validArgs(args)) {
            System.err.print(USAGE);
            System.exit(2);
            return;
        }
        SpringApplication app = new SpringApplication(WithdrawalPilotApplication.class);
        app.setWebApplicationType(WebApplicationType.NONE);
        app.setBannerMode(Banner.Mode.OFF);
        app.setLogStartupInfo(false);
        int exit;
        try (ConfigurableApplicationContext context = app.run()) {
            exit = run(args, context.getEnvironment());
        }
        System.exit(exit);
    }

    private static int run(String[] args, Environment env) {
        String command = args[0];
        try {
            var intent = WithdrawalIntent.of(args[1], args[2], PilotFiles.readText(Path.of(args[3]), 16_384));
            String trustedKey = PilotFiles.readText(fileSetting(env, "SEALLAR_PILOT_PINNED_KEY_FILE"), 1_024);
            var approved = command.equals("submit") ? PilotFiles.readApproval(intent, Path.of(args[4])) : null;
            var client = SeallarClient.builder().withDpopProofProvider(loadProofProvider()).build();
            var token = client.issueToken(
                    required(env, "SEALLAR_PILOT_CLIENT_ID"),
                    PilotFiles.readText(fileSetting(env, "SEALLAR_PILOT_CLIENT_SECRET_FILE"), 1_024),
                    command.equals("status") ? "read" : "read sign");

            if (command.equals("status")) {
                return report(client, intent, client.status(token, intent), trustedKey);
            }
            checkEnrolledKey(client, token, intent, trustedKey);
            if (command.equals("challenge")) {
                var challenge = client.requestApproval(token, intent);
                System.out.printf("request_id=%s%nkey_id=%s%nprotocol=%s%nexpires_at=%d%ndigest_b64=%s%n",
                        intent.getRequestId(), intent.getKeyId(), challenge.getProtocol(),
                        challenge.getExpiresAtEpochSeconds(), challenge.getDigestBase64());
                return 0;
            }
            if (approved.getExpiresAtEpochSeconds() <= Instant.now().getEpochSecond()) {
                System.err.println("The approval has expired. Request a fresh challenge before submitting.");
                return 1;
            }
            var journal = new SubmissionJournal(fileSetting(env, "SEALLAR_PILOT_STATE_DIR"));
            if (!journal.recordFirstAttempt(intent.getRequestId())) {
                System.err.println("Submission already attempted. Run status with the original request ID.");
                return 3;
            }
            SigningResult result;
            try {
                result = client.submit(token, approved);
            } catch (SubmissionUncertainException lostResponse) {
                System.err.println("Submission outcome is uncertain. Looking up the original request ID.");
                try {
                    result = client.status(token, intent);
                } catch (SeallarException | IllegalArgumentException | IllegalStateException lookupFailure) {
                    System.err.println("Status lookup did not establish the outcome. Retry only the status command.");
                    return 3;
                }
            }
            return report(client, intent, result, trustedKey);
        } catch (IOException issue) {
            System.err.println("Could not read an input file or record the submission. Check the configured files and state directory.");
        } catch (SeallarException issue) {
            System.err.println("Seallar rejected the operation or the result could not be verified. Run status to reconcile an attempted submission.");
        } catch (IllegalArgumentException | IllegalStateException | ServiceConfigurationError issue) {
            System.err.println("Pilot configuration, approved request or result validation failed. Check the supplied files and registered proof provider.");
        }
        return 1;
    }

    private static boolean validArgs(String[] args) {
        if (args.length == 0) {
            return false;
        }
        return switch (args[0]) {
            case "challenge", "status" -> args.length == 4;
            case "submit" -> args.length == 5;
            default -> false;
        };
    }

    private static DpopProofProvider loadProofProvider() {
        Iterator<DpopProofProvider> providers = ServiceLoader.load(DpopProofProvider.class).iterator();
        if (!providers.hasNext()) {
            throw new IllegalStateException("An approved DPoP provider is required");
        }
        DpopProofProvider provider = providers.next();
        if (providers.hasNext()) {
            throw new IllegalStateException("Keep one approved provider on the example classpath");
        }
        return provider;
    }

    private static void checkEnrolledKey(SeallarClient client, OAuthToken token, WithdrawalIntent intent, String trustedKey) {
        var key = client.readKey(token, intent.getKeyId());
        if (!key.getPublicKeyDerBase64().equals(trustedKey)) {
            throw new IllegalStateException("Key descriptor does not match the enrolled public key");
        }
    }

    private static int report(SeallarClient client, WithdrawalIntent intent, SigningResult result, String trustedKey) {
        return switch (result.getStatus()) {
            case COMPLETED -> {
                var verified = client.verifyCompleted(intent, result, trustedKey);
                System.out.printf("request_id=%s%nstatus=COMPLETED%nverified=true%ntransaction_hash=%s%n",
                        verified.getRequestId(), verified.getTransactionHash());
                yield 0;
            }
            case RESERVED, SUBMITTED, UNKNOWN -> {
                System.out.printf("request_id=%s%nstatus=%s%nnext=status%n", intent.getRequestId(), result.getStatus());
                yield 3;
            }
            case FAILED -> {
                System.out.printf("request_id=%s%nstatus=FAILED%n", intent.getRequestId());
                yield 1;
            }
        };
    }

    private static String required(Environment env, String setting) {
        String value = env.getProperty(setting);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Missing configuration");
        }
        return value;
    }

    private static Path fileSetting(Environment env, String setting) {
        return Path.of(required(env, setting));
    }
}
