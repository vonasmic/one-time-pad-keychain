package fel.cvut.unit.db;

import fel.cvut.db.RecordRetention;
import fel.cvut.harness.SaeFixtures;
import fel.cvut.harness.SaeSqliteExtension;
import fel.cvut.node.pairlock.PairLockRegistry;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.RegisterExtension;

import javax.sql.DataSource;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static fel.cvut.harness.SaeFixtures.HASH_1;
import static fel.cvut.harness.SaeFixtures.HASH_2;
import static fel.cvut.harness.SaeFixtures.PEER_SAE;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@Timeout(60)
@Tag("unit")
class RecordRetentionSchedulerTest {

    @RegisterExtension
    static final SaeSqliteExtension SQLITE = new SaeSqliteExtension();


    @Test
    void cutoffAndExpiryFollowRetention() {
        Duration retention = Duration.ofDays(3);
        RecordRetention rr = new RecordRetention(SQLITE.origin(), SaeFixtures.registry(SQLITE.origin()), retention);
        assertSame(retention, rr.retention());
        Instant expected = Instant.now().minus(retention);
        assertTrue(Math.abs(Duration.between(expected, rr.cutoff()).toMillis()) < 5_000);
        assertTrue(rr.isExpired(Instant.now().minus(4, ChronoUnit.DAYS)));
        assertFalse(rr.isExpired(Instant.now().minus(2, ChronoUnit.DAYS)));
        assertThrows(NullPointerException.class, () -> rr.isExpired(null));
    }


    @Test
    void startPurgesImmediatelyAndIsIdempotent() throws Exception {
        SaeFixtures.insertRow(SQLITE.origin(), HASH_1, HASH_2, PEER_SAE, PEER_SAE,
                PairLockRegistry.newToken(), Instant.now().minus(30, ChronoUnit.DAYS));
        assertEquals(1, SaeFixtures.countRecords(SQLITE.origin()));
        RecordRetention rr = new RecordRetention(SQLITE.origin(), SaeFixtures.registry(SQLITE.origin()), Duration.ofDays(14));
        Logger logger = Logger.getLogger(RecordRetention.class.getName());
        List<LogRecord> logs = new CopyOnWriteArrayList<>();
        Handler handler = capture(logs, null, null);
        logger.addHandler(handler);
        try {
            rr.start();
            rr.start();
            long deadline = System.currentTimeMillis() + 10_000;
            while (SaeFixtures.countRecords(SQLITE.origin()) != 0 && System.currentTimeMillis() < deadline) {
                Thread.sleep(50);
            }
            assertEquals(0, SaeFixtures.countRecords(SQLITE.origin()));
            assertEquals(1, logs.stream()
                    .filter(record -> record.getMessage().startsWith("Record retention started"))
                    .count(), "a second start does not start another scheduler");
        } finally {
            rr.close();
            logger.removeHandler(handler);
        }
        assertDoesNotThrow(rr::close);
    }

    @Test
    void scheduledPurgeFailureIsLoggedNotThrown() throws Exception {
        DataSource broken = mock(DataSource.class);
        when(broken.getConnection()).thenThrow(new SQLException("db down"));
        RecordRetention rr = new RecordRetention(broken, new PairLockRegistry(broken), Duration.ofDays(1));
        Logger logger = Logger.getLogger(RecordRetention.class.getName());
        List<LogRecord> logs = new CopyOnWriteArrayList<>();
        CountDownLatch logged = new CountDownLatch(1);
        Handler handler = capture(logs, Level.SEVERE, logged);
        logger.addHandler(handler);
        try {
            assertDoesNotThrow(rr::start);
            verify(broken, timeout(10_000).atLeastOnce()).getConnection();
            assertTrue(logged.await(10, TimeUnit.SECONDS), "the scheduled purge failure is logged");
            LogRecord failure = logs.stream()
                    .filter(record -> record.getLevel() == Level.SEVERE)
                    .findFirst().orElseThrow();
            assertEquals("Record retention purge failed: db down", failure.getMessage());
            assertInstanceOf(SQLException.class, failure.getThrown());
            assertEquals("db down", failure.getThrown().getMessage());
        } finally {
            rr.close();
            logger.removeHandler(handler);
        }
        assertThrows(SQLException.class, () -> RecordRetention.purgeExpired(broken, new PairLockRegistry(broken), Duration.ofDays(1)));
    }

    private static Handler capture(List<LogRecord> logs, Level level, CountDownLatch latch) {
        return new Handler() {
            @Override
            public void publish(LogRecord record) {
                logs.add(record);
                if (latch != null && record.getLevel() == level) {
                    latch.countDown();
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
    }

    @Test
    void restartAfterCloseSchedulesAgain() throws Exception {
        DataSource ds = mock(DataSource.class);
        when(ds.getConnection()).thenThrow(new SQLException("x"));
        RecordRetention rr = new RecordRetention(ds, new PairLockRegistry(ds), Duration.ofDays(1));
        rr.start();
        verify(ds, timeout(10_000).times(1)).getConnection();
        rr.close();
        rr.start();
        verify(ds, timeout(10_000).times(2)).getConnection();
        rr.close();
    }
}