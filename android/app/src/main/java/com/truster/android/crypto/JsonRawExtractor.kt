package com.truster.android.crypto

import java.nio.charset.StandardCharsets

/**
 * Extracts the exact unmodified UTF-8 byte slice of a top-level JSON object field.
 *
 * Truster signs the canonical raw JSON bytes of `SignedManifest.payload` using Ed25519.
 * Slicing the raw bytes directly from the HTTP response avoids any whitespace or key-order
 * mutation that a parse-and-reserialize cycle would introduce.
 */
object JsonRawExtractor {
    fun extractTopLevelFieldRawBytes(jsonBytes: ByteArray, fieldName: String): ByteArray? {
        val cursor = Cursor(jsonBytes)
        cursor.skipWhitespace()
        if (cursor.peek() != '{'.code) return null
        cursor.advance()

        cursor.skipWhitespace()
        if (cursor.peek() == '}'.code) return null

        while (!cursor.eof()) {
            cursor.skipWhitespace()
            if (cursor.peek() != '"'.code) return null
            val key = cursor.readString() ?: return null
            cursor.skipWhitespace()
            if (cursor.peek() != ':'.code) return null
            cursor.advance()
            cursor.skipWhitespace()

            val valueStart = cursor.pos
            if (!cursor.skipValue()) return null
            val valueEnd = cursor.pos

            if (key == fieldName) {
                return jsonBytes.copyOfRange(valueStart, valueEnd)
            }

            cursor.skipWhitespace()
            when (cursor.peek()) {
                ','.code -> cursor.advance()
                '}'.code -> return null
                else -> return null
            }
        }
        return null
    }

    private class Cursor(private val buf: ByteArray) {
        var pos: Int = 0

        fun eof(): Boolean = pos >= buf.size

        fun peek(): Int = if (pos < buf.size) buf[pos].toInt() and 0xFF else -1

        fun advance() {
            if (pos < buf.size) pos++
        }

        fun skipWhitespace() {
            while (!eof()) {
                when (peek()) {
                    0x20, 0x09, 0x0A, 0x0D -> pos++
                    else -> return
                }
            }
        }

        fun readString(): String? {
            if (peek() != '"'.code) return null
            val start = pos
            if (!skipString()) return null
            val raw = String(buf, start + 1, pos - start - 2, StandardCharsets.UTF_8)
            // Unescape simple JSON escapes if present
            if (!raw.contains('\\')) return raw
            val sb = StringBuilder(raw.length)
            var i = 0
            while (i < raw.length) {
                val c = raw[i]
                if (c == '\\' && i + 1 < raw.length) {
                    val next = raw[i + 1]
                    when (next) {
                        '"', '\\', '/' -> sb.append(next)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (i + 5 < raw.length) {
                                val hex = raw.substring(i + 2, i + 6)
                                sb.append(hex.toInt(16).toChar())
                                i += 4
                            }
                        }
                        else -> sb.append(next)
                    }
                    i += 2
                } else {
                    sb.append(c)
                    i++
                }
            }
            return sb.toString()
        }

        fun skipValue(): Boolean {
            skipWhitespace()
            return when (peek()) {
                '{'.code -> skipContainer('{'.code, '}'.code)
                '['.code -> skipContainer('['.code, ']'.code)
                '"'.code -> skipString()
                -1 -> false
                else -> skipPrimitive()
            }
        }

        private fun skipString(): Boolean {
            if (peek() != '"'.code) return false
            pos++
            while (!eof()) {
                val b = peek()
                pos++
                if (b == '\\'.code) {
                    if (eof()) return false
                    pos++
                } else if (b == '"'.code) {
                    return true
                }
            }
            return false
        }

        private fun skipContainer(openChar: Int, closeChar: Int): Boolean {
            if (peek() != openChar) return false
            var depth = 0
            while (!eof()) {
                when (peek()) {
                    '"'.code -> if (!skipString()) return false
                    openChar -> {
                        depth++
                        pos++
                    }
                    closeChar -> {
                        depth--
                        pos++
                        if (depth == 0) return true
                    }
                    else -> pos++
                }
            }
            return false
        }

        private fun skipPrimitive(): Boolean {
            val start = pos
            while (!eof()) {
                when (peek()) {
                    ','.code, '}'.code, ']'.code, 0x20, 0x09, 0x0A, 0x0D -> break
                    else -> pos++
                }
            }
            return pos > start
        }
    }
}
