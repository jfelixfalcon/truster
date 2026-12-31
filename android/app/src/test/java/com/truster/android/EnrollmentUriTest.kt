package com.truster.android

import com.truster.android.model.EnrollmentParams
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EnrollmentUriTest {
    private val validPin = "a".repeat(64)

    @Test
    fun parsesGoServerGeneratedEnrollmentUri() {
        val raw = "truster://enroll?name=pixel-9-pro&pin=$validPin&server=https%3A%2F%2Ftruster.emicolabs.com&token=trst_enr_abc123_XYZ"
        val res = EnrollmentParams.parseUri(raw)
        assertTrue("expected success, got $res", res.isSuccess)
        val params = res.getOrThrow()
        assertEquals("https://truster.emicolabs.com", params.serverUrl)
        assertEquals("trst_enr_abc123_XYZ", params.token)
        assertEquals(validPin, params.tlsPin)
        assertEquals("pixel-9-pro", params.endpointName)
    }

    @Test
    fun normalizesColonSeparatedUppercaseTlsPin() {
        val colonPin = "AA:BB:CC:DD:".repeat(8).trimEnd(':')
        val raw = "truster://enroll?server=https%3A%2F%2F192.168.50.162%3A8443%2F&token=trst_enr_1&pin=$colonPin"
        val params = EnrollmentParams.parseUri(raw).getOrThrow()
        assertEquals("https://192.168.50.162:8443", params.serverUrl)
        assertEquals("aabbccdd".repeat(8), params.tlsPin)
    }

    @Test
    fun allowsMissingPinAndName() {
        val raw = "truster://enroll?server=https%3A%2F%2Ftruster.example.com&token=trst_enr_999"
        val params = EnrollmentParams.parseUri(raw).getOrThrow()
        assertEquals("https://truster.example.com", params.serverUrl)
        assertEquals("trst_enr_999", params.token)
        assertEquals("", params.tlsPin)
        assertEquals("", params.endpointName)
    }

    @Test
    fun rejectsWrongScheme() {
        val res = EnrollmentParams.parseUri("https://truster.example.com/enroll?token=abc")
        assertTrue(res.isFailure)
    }

    @Test
    fun rejectsInvalidTlsPinLength() {
        val res = EnrollmentParams.parseUri("truster://enroll?server=https%3A%2F%2Ftruster.example.com&token=abc&pin=1234")
        assertTrue(res.isFailure)
    }

    @Test
    fun rejectsMissingToken() {
        val res = EnrollmentParams.parseUri("truster://enroll?server=https%3A%2F%2Ftruster.example.com")
        assertTrue(res.isFailure)
    }
}
