package com.seallar.examples.pilot;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Records the start of a submission before the first POST. The directory is local to one tenant. */
final class SubmissionJournal {
    private final Path directory;

    SubmissionJournal(Path directory) {
        this.directory = directory;
    }

    boolean recordFirstAttempt(String requestId) throws IOException {
        Files.createDirectories(directory);
        byte[] requestBytes = requestId.getBytes(StandardCharsets.UTF_8);
        Path marker = directory.resolve(markerName(requestBytes));
        try (var entry = FileChannel.open(marker, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ByteBuffer body = ByteBuffer.wrap(requestBytes);
            while (body.hasRemaining()) {
                entry.write(body);
            }
            entry.force(true);
            return true;
        } catch (FileAlreadyExistsException recorded) {
            return false;
        }
    }

    private static String markerName(byte[] requestBytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(requestBytes)) + ".attempt";
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("Java runtime lacks SHA-256", unavailable);
        }
    }
}
