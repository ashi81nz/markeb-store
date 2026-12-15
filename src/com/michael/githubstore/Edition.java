package com.michael.githubstore;

/** Build edition, set by build.sh (EDITION=user|dev) at build time.
 *  User edition (default in source): developer registration and all
 *  developer tools are completely hidden and disabled.
 *  Developer edition: separate package for the owner only, with the
 *  developer dashboard, notifications, channel tools, stats and
 *  owner recovery. This flag alone grants nothing: developer tools
 *  still require owner registration + private code / phone password. */
public final class Edition {
    public static final boolean DEVELOPER_EDITION = false;
    public static final String NAME = "user";
    private Edition() {}
}
