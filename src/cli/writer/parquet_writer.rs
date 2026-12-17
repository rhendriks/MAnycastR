use crate::cli::writer::{MetadataArgs, WriteConfig, has_unknown_tx};
use crate::custom_module::manycastr::reply::ReplyData;
use crate::custom_module::manycastr::{MeasurementReply, MeasurementType, ReplyBatch, TraceReply};
use crate::{ALL_WORKERS, SINGLE_ORIGIN};
use bimap::BiHashMap;
use parquet::basic::{
    Compression as ParquetCompression, Encoding, LogicalType, Repetition, ZstdLevel,
};
use parquet::data_type::{ByteArray, FixedLenByteArray, Int32Type};
use parquet::file::properties::WriterProperties;
use parquet::file::writer::SerializedFileWriter;
use parquet::schema::types::{ColumnPath, Type as SchemaType, TypePtr};
use std::fs::File;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedReceiver;

const ROW_BUFFER_CAPACITY: usize = 1_000_000; // Number of rows to buffer before writing (impacts RAM usage)
const MAX_ROW_GROUP_ROW_COUNT: usize = 1_000_000;
const ZSTD_LEVEL: i32 = 9;
/// Decimal places kept for `rtt` for better compression
const RTT_SCALE: i32 = 1;
/// Digits of the `rtt` DECIMAL (the most an INT32 can hold).
const RTT_PRECISION: i32 = 9;

/// Write results to a Parquet file as they are received from the channel.
/// This function processes the results in batches to optimize writing performance.
///
/// # Arguments
/// * `rx` - The receiver channel that receives the results.
/// * `config` - The configuration for writing results, including file handle, metadata, and measurement type.
pub fn write_results_parquet(mut rx: UnboundedReceiver<ReplyBatch>, config: WriteConfig) {
    let headers = get_parquet_header(config.m_type, config.is_sessions);
    let schema = build_parquet_schema(headers.clone());

    // Get metadata key-value pairs for the Parquet file
    let key_value_tuples = get_parquet_metadata(config.metadata_args, &config.worker_map);

    // Configure writer properties, including compression and metadata
    let key_value_metadata: Vec<parquet::file::metadata::KeyValue> = key_value_tuples
        .into_iter()
        .map(|(key, value)| parquet::file::metadata::KeyValue::new(key, value))
        .collect();

    let props = Arc::new(
        WriterProperties::builder()
            .set_compression(ParquetCompression::ZSTD(
                ZstdLevel::try_new(ZSTD_LEVEL).expect("Invalid zstd level"),
            ))
            .set_key_value_metadata(Some(key_value_metadata)) // Use the clean metadata
            .set_max_row_group_row_count(Some(MAX_ROW_GROUP_ROW_COUNT))
            // Rows are sorted by addr, so neighbouring RTTs are unrelated and deltas don't help;
            // splitting bytes lets ZSTD do better (~11% smaller). Needs DuckDB >= 2.0 to read.
            .set_column_dictionary_enabled(ColumnPath::from("rtt"), false)
            .set_column_encoding(ColumnPath::from("rtt"), Encoding::BYTE_STREAM_SPLIT)
            .build(),
    );

    let mut writer = SerializedFileWriter::new(config.output_file, schema.clone(), props)
        .expect("Failed to create parquet writer");

    tokio::spawn(async move {
        let mut row_buffer: Vec<ParquetDataRow> = Vec::with_capacity(ROW_BUFFER_CAPACITY);

        while let Some(task_result) = rx.recv().await {
            if task_result == ReplyBatch::default() {
                break; // End of stream
            }

            let rx_id = task_result.rx_id;
            let origin_id = task_result.origin_id;
            for reply in task_result.results {
                // Drop rows with an unknown tx_id
                if has_unknown_tx(&reply, config.m_type, &config.worker_map) {
                    continue;
                }
                let parquet_row = match reply.reply_data {
                    Some(ReplyData::Measurement(m_reply)) => measurement_reply_to_parquet_row(
                        m_reply,
                        rx_id,
                        config.m_type,
                        &config.worker_map,
                        origin_id,
                    ),
                    Some(ReplyData::Trace(trace_reply)) => trace_reply_to_parquet_row(
                        trace_reply,
                        rx_id,
                        &config.worker_map,
                        origin_id,
                    ),
                    _ => panic!("Unexpected reply data"),
                };
                row_buffer.push(parquet_row);
            }

            // If the buffer is full, write the batch to the file
            if row_buffer.len() >= ROW_BUFFER_CAPACITY {
                write_batch_to_parquet(&mut writer, &mut row_buffer, &headers)
                    .expect("Failed to write batch to Parquet file");
                row_buffer.clear();
            }
        }

        // Write any remaining rows in the buffer
        if !row_buffer.is_empty() {
            write_batch_to_parquet(&mut writer, &mut row_buffer, &headers)
                .expect("Failed to write final batch to Parquet file");
        }

        // Add end_time on close
        writer.append_key_value_metadata(parquet::file::metadata::KeyValue::new(
            "end_time".to_string(),
            chrono::Utc::now().to_rfc3339(),
        ));
        writer.close().expect("Failed to close Parquet writer");
        rx.close();
    });
}

/// Returns a vector of key-value pairs containing the metadata of the measurement.
pub fn get_parquet_metadata(
    args: MetadataArgs<'_>,
    worker_map: &BiHashMap<u32, String>,
) -> Vec<(String, String)> {
    let mut md = Vec::new();

    // Version of the Parquet output format
    md.push(("format_version".to_string(), "2".to_string()));
    md.push((
        "tool_version".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    ));

    md.push((
        "measurement_type".to_string(),
        args.m_type.as_str().to_string(),
    ));

    let start_time = chrono::DateTime::from_timestamp(args.start_time as i64, 0)
        .map(|t| t.to_rfc3339())
        .unwrap_or_default();
    md.push(("start_time".to_string(), start_time));

    if args.is_responsive {
        md.push(("responsive_mode".to_string(), "true".to_string()));
    }

    md.push(("hitlist_path".to_string(), args.hitlist.to_string()));
    md.push((
        "hitlist_length".to_string(),
        args.hitlist_length.to_string(),
    ));
    md.push(("hitlist_shuffled".to_string(), args.is_shuffle.to_string()));
    md.push(("probing_rate".to_string(), args.probing_rate.to_string()));
    md.push(("worker_interval_ms".to_string(), args.interval.to_string()));
    md.push((
        "probe_interval_s".to_string(),
        args.probe_interval.to_string(),
    ));
    md.push((
        "number_of_probes".to_string(),
        args.number_of_probes.to_string(),
    ));
    if let Some(record) = args.record {
        md.push(("record".to_string(), record.to_string()));
    }
    if let Some(url) = args.url {
        md.push(("url".to_string(), url.to_string()));
    }

    let worker_hostnames: Vec<&String> = args.all_workers.right_values().collect();
    md.push((
        "connected_workers".to_string(),
        serde_json::to_string(&worker_hostnames).unwrap_or_default(),
    ));
    md.push((
        "connected_workers_count".to_string(),
        args.all_workers.len().to_string(),
    ));

    // Structured origin definitions; this mapping is required to interpret the origin_id column
    let configurations = args
        .configurations
        .iter()
        .map(|c| {
            let worker = if c.worker_id == ALL_WORKERS {
                "ALL".to_string()
            } else {
                worker_map
                    .get_by_left(&c.worker_id)
                    .unwrap_or(&String::from("Unknown"))
                    .to_string()
            };
            serde_json::json!({
                "worker": worker,
                "origin_id": c.origin.as_ref().map_or(0, |o| o.origin_id),
                "src": c.origin.as_ref().and_then(|o| o.src).map(|s| s.to_string()),
                "sport": c.origin.as_ref().map_or(0, |o| o.sport),
                "dport": c.origin.as_ref().map_or(0, |o| o.dport),
                "protocol": c.origin.as_ref().map(|o| o.p_type().to_string()),
            })
        })
        .collect::<Vec<_>>();

    md.push((
        "configurations".to_string(),
        serde_json::to_string(&configurations).unwrap_or_default(),
    ));

    md
}

/// Represents a row of data in the Parquet file format.
/// Fields used depend on the measurement type and configuration (unused fields stay None).
#[derive(Default)]
pub struct ParquetDataRow {
    /// Hostname of the probe receiver.
    rx: Option<String>,
    /// Source address of the reply as 16-byte IPv4-mapped-IPv6 (RFC 4291).
    addr: Option<[u8; 16]>,
    /// Time-to-live (TTL) value of the reply.
    ttl: Option<u8>,
    /// Hostname of the probe sender.
    tx: Option<String>,
    /// Round-trip time in ms, computed on the worker (a signed offset in LACeS mode).
    rtt: Option<i32>,
    /// DNS TXT CHAOS record value.
    chaos_data: Option<String>,
    /// Origin ID for multi-origin measurements (source address, ports).
    origin_id: Option<u8>,
    /// Traceroute: destination address of the trace as 16-byte IPv4-mapped-IPv6 (RFC 4291).
    trace_dst: Option<[u8; 16]>,
    /// Traceroute: TTL the probe that triggered this reply was sent with.
    probe_ttl: Option<u8>,
    /// Feed: session of the probe that triggered this reply (0 = no session).
    session: Option<u32>,
}

/// Converts a MeasurementReply into a ParquetDataRow for writing to a Parquet file.
fn measurement_reply_to_parquet_row(
    result: MeasurementReply,
    rx_worker_id: u32,
    m_type: MeasurementType,
    worker_map: &BiHashMap<u32, String>,
    origin_id: u32,
) -> ParquetDataRow {
    let mut row = ParquetDataRow {
        rx: worker_map.get_by_left(&rx_worker_id).cloned(),
        addr: result.src.map(|s| s.to_ipv6_mapped_bytes()),
        ttl: Some(result.ttl as u8),
        chaos_data: result.chaos,
        origin_id: (origin_id != SINGLE_ORIGIN).then_some(origin_id as u8),
        ..Default::default()
    };

    match m_type {
        MeasurementType::AnycastLatency => {
            row.rtt = Some(rtt_to_decimal(result.rtt));
        }
        MeasurementType::Catchment => {
            // Catchment mapping is minimal (rx, addr, ttl)
        }
        MeasurementType::AnycastTraceroute
        | MeasurementType::Tracemap
        | MeasurementType::FeedTrace => {
            panic!("Received MeasurementReply during a traceroute measurement")
        }
        MeasurementType::Laces | MeasurementType::Feed => {
            row.tx = worker_map.get_by_left(&result.tx_id).cloned();
            // CHAOS replies carry no transmit timestamp, so there is no RTT to report
            if row.chaos_data.is_none() {
                row.rtt = Some(rtt_to_decimal(result.rtt));
            }
            // Feed replies are attributed to the session of the target that triggered them
            if m_type == MeasurementType::Feed {
                row.session = Some(result.session_id);
            }
        }
    }

    row
}

/// Rounds an RTT (ms) to `RTT_SCALE` decimal places.
fn rtt_to_decimal(rtt: f32) -> i32 {
    (rtt * 10f32.powi(RTT_SCALE)).round() as i32
}

/// Converts a TraceReply into a ParquetDataRow for writing to a Parquet file.
fn trace_reply_to_parquet_row(
    reply: TraceReply,
    rx_worker_id: u32,
    worker_map: &BiHashMap<u32, String>,
    origin_id: u32,
) -> ParquetDataRow {
    // Unresponsive hops have no calculated RTT, and no worker received a reply
    let (rx, rtt) = if reply.hop_addr.is_some() {
        (
            worker_map.get_by_left(&rx_worker_id).cloned(),
            Some(rtt_to_decimal(reply.rtt)),
        )
    } else {
        (None, None)
    };

    ParquetDataRow {
        rx,
        addr: reply.hop_addr.map(|a| a.to_ipv6_mapped_bytes()),
        ttl: Some(reply.ttl as u8),
        tx: worker_map.get_by_left(&reply.tx_id).cloned(),
        rtt,
        trace_dst: reply.trace_dst.map(|a| a.to_ipv6_mapped_bytes()),
        probe_ttl: Some(reply.probe_ttl as u8),
        origin_id: (origin_id != SINGLE_ORIGIN).then_some(origin_id as u8),
        ..Default::default()
    }
}

/// Returns the fixed superset of columns for a measurement type.
/// The `session` column is only included for feed measurements with sessions enabled.
pub fn get_parquet_header(m_type: MeasurementType, is_sessions: bool) -> Vec<&'static str> {
    match m_type {
        MeasurementType::AnycastTraceroute
        | MeasurementType::Tracemap
        | MeasurementType::FeedTrace => {
            vec![
                "rx",
                "addr",
                "ttl",
                "tx",
                "trace_dst",
                "probe_ttl",
                "rtt",
                "chaos_data",
                "origin_id",
            ]
        }
        MeasurementType::AnycastLatency => {
            vec!["rx", "addr", "ttl", "rtt", "chaos_data", "origin_id"]
        }
        MeasurementType::Catchment => vec!["rx", "addr", "ttl", "chaos_data", "origin_id"],
        MeasurementType::Laces => {
            vec!["rx", "addr", "ttl", "tx", "rtt", "chaos_data", "origin_id"]
        }
        MeasurementType::Feed => {
            let mut header = vec!["rx", "addr", "ttl", "tx", "rtt", "chaos_data", "origin_id"];
            if is_sessions {
                header.push("session");
            }
            header
        }
    }
}

/// Creates a parquet data schema from the headers based on the measurement type and configuration.
///
/// # Arguments
/// * `headers` - Used headers (based on measurement type)
pub fn build_parquet_schema(headers: Vec<&str>) -> TypePtr {
    let mut fields = Vec::new();

    for &header in &headers {
        let field = match header {
            "rx" | "tx" | "chaos_data" => {
                SchemaType::primitive_type_builder(header, parquet::basic::Type::BYTE_ARRAY)
                    .with_repetition(Repetition::OPTIONAL)
                    .with_logical_type(Some(LogicalType::String))
                    .build()
                    .unwrap()
            }
            "addr" | "trace_dst" => SchemaType::primitive_type_builder(
                header,
                parquet::basic::Type::FIXED_LEN_BYTE_ARRAY,
            )
            .with_repetition(Repetition::OPTIONAL)
            .with_length(16)
            .build()
            .unwrap(),
            "ttl" | "origin_id" | "probe_ttl" => {
                SchemaType::primitive_type_builder(header, parquet::basic::Type::INT32)
                    .with_repetition(Repetition::OPTIONAL)
                    .with_logical_type(Some(LogicalType::integer(8, false)))
                    .build()
                    .unwrap()
            }
            "session" => SchemaType::primitive_type_builder(header, parquet::basic::Type::INT32)
                .with_repetition(Repetition::OPTIONAL)
                .with_logical_type(Some(LogicalType::integer(16, false)))
                .build()
                .unwrap(),
            // Milliseconds as decimal: stored as an integer, read back as ms by readers
            "rtt" => SchemaType::primitive_type_builder(header, parquet::basic::Type::INT32)
                .with_repetition(Repetition::OPTIONAL)
                .with_logical_type(Some(LogicalType::decimal(RTT_SCALE, RTT_PRECISION)))
                .with_precision(RTT_PRECISION)
                .with_scale(RTT_SCALE)
                .build()
                .unwrap(),
            _ => panic!("Unknown header column: {header}"),
        };
        fields.push(Arc::new(field));
    }

    Arc::new(
        SchemaType::group_type_builder("schema")
            .with_fields(fields)
            .build()
            .unwrap(),
    )
}

/// Writes a batch of ParquetDataRow to the Parquet file using the provided writer.
/// The batch is sorted by reply source address for better compression.
pub fn write_batch_to_parquet(
    writer: &mut SerializedFileWriter<File>,
    batch: &mut [ParquetDataRow],
    headers: &[&str],
) -> Result<(), parquet::errors::ParquetError> {
    batch.sort_unstable_by_key(|row| row.addr);

    let mut row_group_writer = writer.next_row_group()?;

    for &header in headers {
        if let Some(mut col_writer) = row_group_writer.next_column()? {
            match header {
                "rx" | "tx" | "chaos_data" => {
                    let mut values = Vec::with_capacity(batch.len());
                    let def_levels: Vec<i16> = batch
                        .iter()
                        .map(|row| {
                            let opt_val = match header {
                                "rx" => row.rx.as_ref(),
                                "tx" => row.tx.as_ref(),
                                "chaos_data" => row.chaos_data.as_ref(),
                                _ => None,
                            };
                            if let Some(val) = opt_val {
                                values.push(ByteArray::from(val.as_str()));
                                1
                            } else {
                                0
                            }
                        })
                        .collect();
                    col_writer
                        .typed::<parquet::data_type::ByteArrayType>()
                        .write_batch(&values, Some(&def_levels), None)?;
                }
                "addr" | "trace_dst" => {
                    let mut values: Vec<FixedLenByteArray> = Vec::with_capacity(batch.len());
                    let def_levels: Vec<i16> = batch
                        .iter()
                        .map(|row| {
                            let opt_val = match header {
                                "addr" => row.addr.as_ref(),
                                "trace_dst" => row.trace_dst.as_ref(),
                                _ => None,
                            };
                            if let Some(val) = opt_val {
                                values.push(ByteArray::from(val.as_slice()).into());
                                1
                            } else {
                                0
                            }
                        })
                        .collect();
                    col_writer
                        .typed::<parquet::data_type::FixedLenByteArrayType>()
                        .write_batch(&values, Some(&def_levels), None)?;
                }
                "ttl" | "origin_id" | "probe_ttl" => {
                    let mut values = Vec::with_capacity(batch.len());
                    let def_levels: Vec<i16> = batch
                        .iter()
                        .map(|row| {
                            let opt_val: Option<u8> = match header {
                                "ttl" => row.ttl,
                                "origin_id" => row.origin_id,
                                "probe_ttl" => row.probe_ttl,
                                _ => None,
                            };
                            if let Some(val) = opt_val {
                                values.push(val as i32);
                                1
                            } else {
                                0
                            }
                        })
                        .collect();
                    col_writer.typed::<Int32Type>().write_batch(
                        &values,
                        Some(&def_levels),
                        None,
                    )?;
                }
                "session" => {
                    let mut values = Vec::with_capacity(batch.len());
                    let def_levels: Vec<i16> = batch
                        .iter()
                        .map(|row| {
                            if let Some(val) = row.session {
                                values.push(val as i32);
                                1
                            } else {
                                0
                            }
                        })
                        .collect();
                    col_writer.typed::<Int32Type>().write_batch(
                        &values,
                        Some(&def_levels),
                        None,
                    )?;
                }
                "rtt" => {
                    let mut values = Vec::with_capacity(batch.len());
                    let def_levels: Vec<i16> = batch
                        .iter()
                        .map(|row| {
                            if let Some(val) = row.rtt {
                                values.push(val);
                                1
                            } else {
                                0
                            }
                        })
                        .collect();
                    col_writer.typed::<Int32Type>().write_batch(
                        &values,
                        Some(&def_levels),
                        None,
                    )?;
                }
                _ => {}
            }
            col_writer.close()?;
        }
    }
    row_group_writer.close()?;
    Ok(())
}
