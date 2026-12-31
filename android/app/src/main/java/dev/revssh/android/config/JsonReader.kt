package dev.revssh.android.config

internal sealed class JsonValue {
    data class Str(val value: String) : JsonValue()
    data class Num(val raw: String) : JsonValue()
    data class Bool(val value: Boolean) : JsonValue()
    data object Null : JsonValue()
}

/**
 * Minimal strict JSON reader for the flat bootstrap object:
 * rejects duplicate keys, nested objects/arrays, trailing data, invalid
 * escapes, control characters, non-JSON whitespace and non-canonical numbers.
 */
internal class JsonReader(private val source: String) {
    private var pos = 0
    private val numberPattern = Regex("^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")

    fun readObject(): Map<String, JsonValue> {
        skipWhitespace()
        expect('{')
        val out = LinkedHashMap<String, JsonValue>()
        skipWhitespace()
        if (peek() == '}') {
            pos += 1
            skipWhitespace()
            ensureEnd()
            return out
        }
        while (true) {
            skipWhitespace()
            if (peek() != '"') fail("expected string object key")
            val key = readString()
            if (out.containsKey(key)) fail("duplicate key '$key'")
            skipWhitespace()
            expect(':')
            skipWhitespace()
            out[key] = readValue()
            skipWhitespace()
            when (peek()) {
                ',' -> pos += 1
                '}' -> {
                    pos += 1
                    break
                }
                else -> fail("expected ',' or '}'")
            }
        }
        skipWhitespace()
        ensureEnd()
        return out
    }

    private fun readValue(): JsonValue {
        return when (val c = peek()) {
            '"' -> JsonValue.Str(readString())
            '{' -> fail("nested objects are not allowed")
            '[' -> fail("arrays are not allowed")
            't' -> {
                expectLiteral("true")
                JsonValue.Bool(true)
            }
            'f' -> {
                expectLiteral("false")
                JsonValue.Bool(false)
            }
            'n' -> {
                expectLiteral("null")
                JsonValue.Null
            }
            else -> {
                if (c == '-' || c in '0'..'9') {
                    readNumber()
                } else {
                    fail("unexpected value")
                }
            }
        }
    }

    private fun readNumber(): JsonValue {
        val rest = source.substring(pos)
        val match = numberPattern.find(rest)
            ?: fail("invalid number")
        if (match.range.first != 0) fail("invalid number")
        pos += match.value.length
        return JsonValue.Num(match.value)
    }

    private fun readString(): String {
        expect('"')
        val sb = StringBuilder()
        while (pos < source.length) {
            val c = source[pos++]
            when {
                c == '"' -> return sb.toString()
                c == '\\' -> {
                    if (pos >= source.length) fail("unterminated escape")
                    when (val esc = source[pos++]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > source.length) fail("truncated unicode escape")
                            val hex = source.substring(pos, pos + 4)
                            if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                                fail("invalid unicode escape")
                            }
                            sb.append(hex.toInt(16).toChar())
                            pos += 4
                        }
                        else -> fail("invalid escape '\\$esc'")
                    }
                }
                c.code < 0x20 -> fail("control character in string")
                else -> sb.append(c)
            }
        }
        fail("unterminated string")
    }

    private fun expectLiteral(literal: String) {
        if (!source.startsWith(literal, pos)) fail("unexpected literal")
        pos += literal.length
        if (pos < source.length) {
            val next = source[pos]
            if (next !in charArrayOf(' ', '\t', '\n', '\r', ',', '}', ']')) fail("invalid literal boundary")
        }
    }

    private fun expect(c: Char) {
        if (pos >= source.length || source[pos] != c) fail("expected '$c'")
        pos += 1
    }

    private fun peek(): Char {
        if (pos >= source.length) fail("unexpected end of JSON")
        return source[pos]
    }

    private fun skipWhitespace() {
        while (pos < source.length) {
            when (source[pos]) {
                ' ', '\t', '\n', '\r' -> pos += 1
                else -> return
            }
        }
    }

    private fun ensureEnd() {
        if (pos != source.length) fail("trailing data after JSON object")
    }

    private fun fail(message: String): Nothing = throw IllegalArgumentException(message)
}
