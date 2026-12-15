package com.markeb.store;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Minimal framework-only replacement for AndroidX FileProvider.
 * Serves downloaded APK files from the app-private downloads directory
 * to the system package installer via a content:// Uri.
 * Authority must match AndroidManifest.xml: com.markeb.store.provider
 */
public class ApkProvider extends ContentProvider {

    public static final String AUTHORITY = "com.markeb.store.provider";

    @Override
    public boolean onCreate() {
        return true;
    }

    private File fileForUri(Uri uri) {
        // Strict shape: content://AUTHORITY/downloads/<fileName> only.
        try {
            if (uri == null || !AUTHORITY.equals(uri.getAuthority())) return null;
            java.util.List<String> seg = uri.getPathSegments();
            if (seg == null || seg.size() != 2 || !"downloads".equals(seg.get(0))) return null;
            String name = seg.get(1);
            if (name == null || name.isEmpty() || name.contains("/")
                    || name.contains("\\") || name.contains("..")) return null;
            File base = getContext().getExternalFilesDir(null);
            if (base == null) base = getContext().getFilesDir();
            File dir = new File(base, "downloads");
            File file = new File(dir, name);
            String dirPath = dir.getCanonicalPath();
            String filePath = file.getCanonicalPath();
            if (!filePath.startsWith(dirPath + File.separator)) return null;
            return file;
        } catch (Exception e) { return null; }
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (mode != null && !"r".equals(mode)) {
            throw new FileNotFoundException("Read-only provider");
        }
        File file = fileForUri(uri);
        if (file == null || !file.isFile()) {
            throw new FileNotFoundException("No such file: " + uri);
        }
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public String getType(Uri uri) {
        return "application/vnd.android.package-archive";
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        File file = fileForUri(uri);
        if (file == null) return new MatrixCursor(
                new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
        MatrixCursor cursor = new MatrixCursor(
                new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
        if (file.isFile()) {
            cursor.addRow(new Object[]{file.getName(), file.length()});
        }
        return cursor;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }
}
