use super::*;
use rusqlite::{CachedStatement, types::ValueRef};

// Point writes and full inspection share column encoding, tag order and PK order.
pub(super) fn statements(db: &Connection, point: bool) -> Result<Vec<CachedStatement<'_>>> {
    let filter = if point { "WHERE s=?1" } else { "" };
    Ok([
        ("revision", "r"),
        ("unit", "u"),
        ("witness", "w"),
        ("binding", "b"),
        ("authority_action", "a"),
        ("dependency", "src_kind,src_id,dst_kind,dst_id,relation"),
        ("revocation", "v"),
        ("erasure_effect", "v,ordinal,stage"),
    ]
    .into_iter()
    .map(|(table, pk)| {
        db.prepare_cached(&format!("SELECT * FROM {table} {filter} ORDER BY s,{pk}"))
    })
    .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn stream<'a>(
    statements: &'a mut [CachedStatement<'_>],
    key: &[Id],
) -> Result<impl FnMut(Id) -> Result<Merkle> + use<'a>> {
    let mut streams = Vec::new();
    for (tag, st) in statements.iter_mut().enumerate() {
        let rows = st.query_map(rusqlite::params_from_iter(key), move |row| {
            let mut w = Wire::default();
            w.i(tag as i64);
            for i in 0..row.as_ref().column_count() {
                match row.get_ref(i)? {
                    ValueRef::Null => w.0.push(0),
                    ValueRef::Integer(v) => {
                        w.0.push(1);
                        w.i(v);
                    }
                    ValueRef::Text(v) => {
                        w.0.push(2);
                        w.bytes(v);
                    }
                    ValueRef::Blob(v) => {
                        w.0.push(3);
                        w.bytes(v);
                    }
                    _ => return Err(rusqlite::Error::InvalidQuery),
                }
            }
            Ok((row.get::<_, Id>("s")?, w))
        })?;
        streams.push(rows.peekable());
    }
    Ok(move |s| {
        let mut tree = Merkle::default();
        for rows in &mut streams {
            while let Some(next) = rows.peek() {
                if let Ok((seq, _)) = next
                    && *seq > s
                {
                    break;
                }
                let (seq, wire) = rows.next().unwrap()?;
                ensure!(seq == s, "delta sequence");
                tree.push(&wire.0);
            }
        }
        Ok(tree)
    })
}
pub(super) fn delta(db: &Connection, s: Id) -> Result<Merkle> {
    stream(&mut statements(db, true)?, &[s])?(s)
}
