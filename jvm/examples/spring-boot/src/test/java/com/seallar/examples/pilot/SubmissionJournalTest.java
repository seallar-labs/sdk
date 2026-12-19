package com.seallar.examples.pilot;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Executors;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SubmissionJournalTest {
    @TempDir Path directory;

    @Test
    void aNewProcessCannotPostAnAlreadyAttemptedId() throws IOException {
        assertTrue(new SubmissionJournal(directory).recordFirstAttempt("request-1"));
        assertFalse(new SubmissionJournal(directory).recordFirstAttempt("request-1"));
        assertTrue(new SubmissionJournal(directory).recordFirstAttempt("request-2"));
    }

    @Test
    void concurrentAttemptsHaveOnlyOneWinner() throws Exception {
        var pool = Executors.newFixedThreadPool(2);
        try {
            var first = pool.submit(() -> new SubmissionJournal(directory).recordFirstAttempt("request-1"));
            var second = pool.submit(() -> new SubmissionJournal(directory).recordFirstAttempt("request-1"));
            assertNotEquals(first.get(), second.get());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void unreadableStateDoesNotPermitSubmission() throws IOException {
        Path obstructed = Files.createFile(directory.resolve("not-a-directory"));
        assertThrows(IOException.class, () -> new SubmissionJournal(obstructed).recordFirstAttempt("request-1"));
    }
}
