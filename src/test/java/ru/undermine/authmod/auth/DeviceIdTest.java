package ru.undermine.authmod.auth;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DeviceIdTest {
    @Test
    void acceptsSha256DeviceIds() {
        String id = GlobalStorage.sha256Hex("test-device");
        assertEquals(64, id.length());
        assertTrue(DeviceIdProvider.isValid(id));
    }

    @Test
    void rejectsInvalidDeviceIds() {
        assertFalse(DeviceIdProvider.isValid(null));
        assertFalse(DeviceIdProvider.isValid("short"));
        assertFalse(DeviceIdProvider.isValid("has spaces and invalid chars!"));
        assertTrue(DeviceIdProvider.isValid("0123456789abcdef0123456789abcdef"));
    }

    @Test
    void masksDeviceIdsForLogs() {
        String id = GlobalStorage.sha256Hex("test-device");
        String masked = GlobalStorage.mask(id);
        assertFalse(masked.contains(id));
        assertTrue(masked.startsWith(id.substring(0, 8)));
    }

    @Test
    void machineIdHashIsStable() {
        String raw = GlobalStorage.machineId();
        Assumptions.assumeTrue(raw != null && !raw.isBlank(), "No OS machine id in this environment");

        String first = GlobalStorage.sha256Hex(raw);
        String second = GlobalStorage.sha256Hex(raw);
        assertEquals(first, second);
        assertTrue(DeviceIdProvider.isValid(first));
        assertNotEquals(raw, first);
    }
}
