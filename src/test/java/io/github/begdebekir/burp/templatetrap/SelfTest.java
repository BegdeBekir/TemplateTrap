package io.github.begdebekir.burp.templatetrap;

import io.github.begdebekir.burp.test.T;

import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SelfTest {
    static final Pattern MUL = Pattern.compile("\\{\\{(\\d+)\\*(\\d+)\\}\\}");
    static final Pattern STR3 = Pattern.compile("\\{\\{'(\\w+)'\\*3\\}\\}");
    static final Pattern TWIG = Pattern.compile("\\{\\{'(\\w+)'\\|upper~'(\\w+)'\\}\\}");
    static final Pattern FM_MUL = Pattern.compile("\\$\\{(\\d+)\\*(\\d+)\\}");
    static final Pattern FM_UP = Pattern.compile("\\$\\{'(\\w+)'\\?upper_case\\}");

    static String page(String s) { return "<html><p>Hello " + s + "</p></html>"; }

    /** Simulated Jinja2: evaluates {{a*b}} and {{'w'*3}}. */
    static String jinja(String in) {
        Matcher m = MUL.matcher(in);
        if (m.matches()) return page(Long.toString(Long.parseLong(m.group(1)) * Long.parseLong(m.group(2))));
        m = STR3.matcher(in);
        if (m.matches()) return page(m.group(1).repeat(3));
        if (in.contains("{{") || in.contains("{%")) return "jinja2.exceptions.TemplateSyntaxError: unexpected";
        return page(in);
    }

    /** Simulated Twig: numbers multiply, string*3 gives 0, has |upper and ~. */
    static String twig(String in) {
        Matcher m = MUL.matcher(in);
        if (m.matches()) return page(Long.toString(Long.parseLong(m.group(1)) * Long.parseLong(m.group(2))));
        if (STR3.matcher(in).matches()) return page("0");
        m = TWIG.matcher(in);
        if (m.matches()) return page(m.group(1).toUpperCase() + m.group(2));
        return page(in);
    }

    static String freemarker(String in) {
        Matcher m = FM_MUL.matcher(in);
        if (m.matches()) return page(Long.toString(Long.parseLong(m.group(1)) * Long.parseLong(m.group(2))));
        m = FM_UP.matcher(in);
        if (m.matches()) return page(m.group(1).toUpperCase());
        return page(in);
    }

    static String safe(String in) {
        return page(in.replace("<", "&lt;"));
    }

    public static void main(String[] args) {
        String base = page("test");
        Ssti.Result r = Ssti.probe(SelfTest::jinja, base, true);
        T.check("Jinja2 detected", r != null && r.confirmed());
        T.eq("Jinja2 family", "{{ }}", r.family());
        T.eq("Jinja2 fingerprint", "Jinja2 / Tornado (Python)", r.engine());

        r = Ssti.probe(SelfTest::twig, base, true);
        T.check("Twig detected", r != null && r.confirmed());
        T.eq("Twig fingerprint", "Twig (PHP)", r.engine());

        r = Ssti.probe(SelfTest::freemarker, base, true);
        T.check("FreeMarker detected", r != null && r.confirmed());
        T.eq("FreeMarker family", "${ }", r.family());
        T.eq("FreeMarker fingerprint", "FreeMarker (Java)", r.engine());

        T.check("safe reflection is not flagged", Ssti.probe(SelfTest::safe, base, true) == null);

        Function<String, String> errOnly = in -> in.equals(Ssti.ERROR_POLYGLOT)
                ? "org.apache.velocity.exception.ParseErrorException" : page(in);
        r = Ssti.probe(errOnly, base, true);
        T.check("error-based detection", r != null && !r.confirmed() && r.engine().contains("Velocity"));
        T.check("error probe can be disabled", Ssti.probe(errOnly, base, false) == null);

        Ssti.Arithmetic a = Ssti.arithmetic();
        T.check("product already in baseline is not evidence", !Ssti.evaluated(page(a.product()), page(a.product()), a));
        T.check("every family wraps", Ssti.FAMILIES.stream().allMatch(f -> f.wrap("7*7").contains("7*7")));
        T.done();
    }
}
