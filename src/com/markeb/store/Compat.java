package com.markeb.store;

import java.util.Iterator;

/** API-21-safe replacements for Java 8/9 library calls that Android
 *  only provides from API 24/26 (String.join, Map.getOrDefault,
 *  Collection.removeIf, Map.computeIfAbsent). No desugaring in the
 *  manual build, so these helpers keep minSdk 21 crash-free. */
public final class Compat {
    private Compat() { }

    public static String join(String sep, Iterable<?> parts) {
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (Object p : parts) {
            if (!first) sb.append(sep);
            first = false;
            sb.append(p == null ? "" : p.toString());
        }
        return sb.toString();
    }

    public static <K, V> V getOrDefault(java.util.Map<K, V> map, K key,
                                        V def) {
        V v = map.get(key);
        return v == null ? def : v;
    }

    public interface Pred<T> { boolean test(T t); }
    public interface Factory<K, V> { V create(K key); }

    public static <T> boolean removeIf(java.util.Collection<T> c,
                                       Pred<T> pred) {
        boolean removed = false;
        Iterator<T> it = c.iterator();
        while (it.hasNext()) {
            if (pred.test(it.next())) { it.remove(); removed = true; }
        }
        return removed;
    }

    public static <K, V> V computeIfAbsent(java.util.Map<K, V> map, K key,
                                           Factory<K, V> factory) {
        V v = map.get(key);
        if (v == null) {
            v = factory.create(key);
            map.put(key, v);
        }
        return v;
    }
}
