package com.scamshield;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import java.util.ArrayList;
import java.util.List;

/** Local history of risky messages (last 50). */
public class EventStore extends SQLiteOpenHelper {
    public EventStore(Context c) { super(c, "events.db", null, 1); }

    @Override public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE events(text TEXT PRIMARY KEY, time INTEGER, source TEXT, sender TEXT)");
    }
    @Override public void onUpgrade(SQLiteDatabase db, int from, int to) { }

    /** Saves the event; returns false if this text was already stored. */
    public boolean add(AttackChain.Event e) {
        if (e.result.score < 20) return false;
        ContentValues v = new ContentValues();
        v.put("text", e.text); v.put("time", e.time); v.put("source", e.source); v.put("sender", e.sender);
        SQLiteDatabase db = getWritableDatabase();
        long id = db.insertWithOnConflict("events", null, v, SQLiteDatabase.CONFLICT_IGNORE);
        db.execSQL("DELETE FROM events WHERE text NOT IN (SELECT text FROM events ORDER BY time DESC LIMIT 50)");
        return id != -1;
    }

    public List<AttackChain.Event> all() {
        List<AttackChain.Event> list = new ArrayList<>();
        try (Cursor c = getReadableDatabase().rawQuery("SELECT time, source, sender, text FROM events ORDER BY time", null)) {
            while (c.moveToNext()) list.add(new AttackChain.Event(c.getLong(0), c.getString(1), c.getString(2), c.getString(3)));
        }
        return list;
    }

    public void clear() { getWritableDatabase().delete("events", null, null); }
}
