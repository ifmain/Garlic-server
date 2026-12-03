use rusqlite::{Connection, TransactionBehavior};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Older registry images predate the maintenance table.
pub fn nodes(db: &Connection) -> Result<Vec<String>> {
    if !db.table_exists(None, "node_maintenance")? {
        return Ok(Vec::new());
    }
    let mut statement = db.prepare("SELECT node FROM node_maintenance ORDER BY node")?;
    Ok(statement
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

pub fn set(db: &mut Connection, host: &str, enabled: bool) -> Result<()> {
    let node = match host.trim_end_matches('.').to_ascii_lowercase().as_str() {
        "t1" | "t1.cs2u.ru" | "80.64.31.193" => "t1",
        "t2" | "w3" | "t2.cs2u.ru" | "w3.cs2u.ru" | "194.87.111.169" => "t2",
        "s1" | "s1.cs2u.ru" => "s1",
        "s2" | "s2.cs2u.ru" | "179.254.152.111" => "s2",
        "s3" | "s3.cs2u.ru" | "212.34.147.227" => "s3",
        _ => return Err("unknown fleet node".into()),
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !tx.table_exists(None, "subscriptions")? {
        return Err("expected an existing subscription registry".into());
    }
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS node_maintenance (node TEXT PRIMARY KEY NOT NULL) STRICT",
    )?;
    if enabled {
        tx.execute(
            "INSERT INTO node_maintenance(node) VALUES (?) ON CONFLICT DO NOTHING",
            [node],
        )?;
    } else {
        tx.execute("DELETE FROM node_maintenance WHERE node=?", [node])?;
    }
    tx.commit()?;
    Ok(())
}
