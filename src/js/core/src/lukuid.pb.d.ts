// SPDX-License-Identifier: Apache-2.0
import * as $protobuf from "protobufjs";
import Long = require("long");
/** Namespace lukuid. */
export namespace lukuid {

    /** Status enum. */
    enum Status {
        STATUS_UNKNOWN = 0,
        STATUS_OK = 1,
        STATUS_ERROR = 2,
        STATUS_READY = 3
    }

    /** UploadMode enum. */
    enum UploadMode {
        UPLOAD_MODE_NONE = 0,
        UPLOAD_MODE_HTTP = 1
    }

    /** UploadAuth enum. */
    enum UploadAuth {
        UPLOAD_AUTH_NONE = 0,
        UPLOAD_AUTH_TOKEN = 1,
        UPLOAD_AUTH_MTLS = 2
    }

    /** UploadTokenType enum. */
    enum UploadTokenType {
        UPLOAD_TOKEN_TYPE_HEADER = 0,
        UPLOAD_TOKEN_TYPE_QUERY = 1,
        UPLOAD_TOKEN_TYPE_BODY = 2,
        UPLOAD_TOKEN_TYPE_BEARER = 3
    }

    /** FetchWindow enum. */
    enum FetchWindow {
        FETCH_WINDOW_NONE = 0,
        FETCH_WINDOW_HOURLY = 1,
        FETCH_WINDOW_DAILY = 2,
        FETCH_WINDOW_WEEKLY = 3,
        FETCH_WINDOW_MONTHLY = 4
    }

    /** Properties of a MetricStats. */
    interface IMetricStats {

        /** MetricStats avg */
        avg?: (number|null);

        /** MetricStats min */
        min?: (number|null);

        /** MetricStats max */
        max?: (number|null);

        /** MetricStats variance */
        variance?: (number|null);

        /** MetricStats count */
        count?: (number|null);
    }

    /** Represents a MetricStats. */
    class MetricStats implements IMetricStats {

        /**
         * Constructs a new MetricStats.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IMetricStats);

        /** MetricStats avg. */
        public avg: number;

        /** MetricStats min. */
        public min: number;

        /** MetricStats max. */
        public max: number;

        /** MetricStats variance. */
        public variance: number;

        /** MetricStats count. */
        public count: number;

        /**
         * Creates a new MetricStats instance using the specified properties.
         * @param [properties] Properties to set
         * @returns MetricStats instance
         */
        public static create(properties?: lukuid.IMetricStats): lukuid.MetricStats;

        /**
         * Encodes the specified MetricStats message. Does not implicitly {@link lukuid.MetricStats.verify|verify} messages.
         * @param message MetricStats message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IMetricStats, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified MetricStats message, length delimited. Does not implicitly {@link lukuid.MetricStats.verify|verify} messages.
         * @param message MetricStats message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IMetricStats, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a MetricStats message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns MetricStats
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.MetricStats;

        /**
         * Decodes a MetricStats message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns MetricStats
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.MetricStats;

        /**
         * Verifies a MetricStats message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a MetricStats message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns MetricStats
         */
        public static fromObject(object: { [k: string]: any }): lukuid.MetricStats;

        /**
         * Creates a plain object from a MetricStats message. Also converts values to other types if specified.
         * @param message MetricStats
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.MetricStats, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this MetricStats to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for MetricStats
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a MetricValue. */
    interface IMetricValue {

        /** MetricValue value */
        value?: (number|null);

        /** MetricValue stats */
        stats?: (lukuid.IMetricStats|null);
    }

    /** Represents a MetricValue. */
    class MetricValue implements IMetricValue {

        /**
         * Constructs a new MetricValue.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IMetricValue);

        /** MetricValue value. */
        public value?: (number|null);

        /** MetricValue stats. */
        public stats?: (lukuid.IMetricStats|null);

        /** MetricValue kind. */
        public kind?: ("value"|"stats");

        /**
         * Creates a new MetricValue instance using the specified properties.
         * @param [properties] Properties to set
         * @returns MetricValue instance
         */
        public static create(properties?: lukuid.IMetricValue): lukuid.MetricValue;

        /**
         * Encodes the specified MetricValue message. Does not implicitly {@link lukuid.MetricValue.verify|verify} messages.
         * @param message MetricValue message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IMetricValue, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified MetricValue message, length delimited. Does not implicitly {@link lukuid.MetricValue.verify|verify} messages.
         * @param message MetricValue message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IMetricValue, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a MetricValue message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns MetricValue
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.MetricValue;

        /**
         * Decodes a MetricValue message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns MetricValue
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.MetricValue;

        /**
         * Verifies a MetricValue message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a MetricValue message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns MetricValue
         */
        public static fromObject(object: { [k: string]: any }): lukuid.MetricValue;

        /**
         * Creates a plain object from a MetricValue message. Also converts values to other types if specified.
         * @param message MetricValue
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.MetricValue, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this MetricValue to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for MetricValue
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a FetchRequest. */
    interface IFetchRequest {

        /** FetchRequest query */
        query?: (string|null);

        /** FetchRequest offset */
        offset?: (number|null);

        /** FetchRequest limit */
        limit?: (number|null);

        /** FetchRequest fetchFull */
        fetchFull?: (boolean|null);

        /** FetchRequest starts */
        starts?: (number|Long|null);

        /** FetchRequest ends */
        ends?: (number|Long|null);

        /** FetchRequest window */
        window?: (lukuid.FetchWindow|null);
    }

    /** Represents a FetchRequest. */
    class FetchRequest implements IFetchRequest {

        /**
         * Constructs a new FetchRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IFetchRequest);

        /** FetchRequest query. */
        public query: string;

        /** FetchRequest offset. */
        public offset: number;

        /** FetchRequest limit. */
        public limit: number;

        /** FetchRequest fetchFull. */
        public fetchFull: boolean;

        /** FetchRequest starts. */
        public starts: (number|Long);

        /** FetchRequest ends. */
        public ends: (number|Long);

        /** FetchRequest window. */
        public window: lukuid.FetchWindow;

        /**
         * Creates a new FetchRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns FetchRequest instance
         */
        public static create(properties?: lukuid.IFetchRequest): lukuid.FetchRequest;

        /**
         * Encodes the specified FetchRequest message. Does not implicitly {@link lukuid.FetchRequest.verify|verify} messages.
         * @param message FetchRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IFetchRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified FetchRequest message, length delimited. Does not implicitly {@link lukuid.FetchRequest.verify|verify} messages.
         * @param message FetchRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IFetchRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a FetchRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns FetchRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.FetchRequest;

        /**
         * Decodes a FetchRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns FetchRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.FetchRequest;

        /**
         * Verifies a FetchRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a FetchRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns FetchRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.FetchRequest;

        /**
         * Creates a plain object from a FetchRequest message. Also converts values to other types if specified.
         * @param message FetchRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.FetchRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this FetchRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for FetchRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a GetRecordRequest. */
    interface IGetRecordRequest {

        /** GetRecordRequest id */
        id?: (string|null);
    }

    /** Represents a GetRecordRequest. */
    class GetRecordRequest implements IGetRecordRequest {

        /**
         * Constructs a new GetRecordRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IGetRecordRequest);

        /** GetRecordRequest id. */
        public id: string;

        /**
         * Creates a new GetRecordRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns GetRecordRequest instance
         */
        public static create(properties?: lukuid.IGetRecordRequest): lukuid.GetRecordRequest;

        /**
         * Encodes the specified GetRecordRequest message. Does not implicitly {@link lukuid.GetRecordRequest.verify|verify} messages.
         * @param message GetRecordRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IGetRecordRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified GetRecordRequest message, length delimited. Does not implicitly {@link lukuid.GetRecordRequest.verify|verify} messages.
         * @param message GetRecordRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IGetRecordRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a GetRecordRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns GetRecordRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.GetRecordRequest;

        /**
         * Decodes a GetRecordRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns GetRecordRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.GetRecordRequest;

        /**
         * Verifies a GetRecordRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a GetRecordRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns GetRecordRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.GetRecordRequest;

        /**
         * Creates a plain object from a GetRecordRequest message. Also converts values to other types if specified.
         * @param message GetRecordRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.GetRecordRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this GetRecordRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for GetRecordRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an AttestRequest. */
    interface IAttestRequest {

        /** AttestRequest parentId */
        parentId?: (string|null);

        /** AttestRequest signature */
        signature?: (Uint8Array|null);

        /** AttestRequest checksum */
        checksum?: (string|null);

        /** AttestRequest mime */
        mime?: (string|null);

        /** AttestRequest type */
        type?: (string|null);

        /** AttestRequest title */
        title?: (string|null);

        /** AttestRequest lat */
        lat?: (number|null);

        /** AttestRequest lng */
        lng?: (number|null);

        /** AttestRequest content */
        content?: (string|null);

        /** AttestRequest merkleRoot */
        merkleRoot?: (string|null);

        /** AttestRequest id */
        id?: (string|null);

        /** AttestRequest event */
        event?: (string|null);

        /** AttestRequest status */
        status?: (string|null);

        /** AttestRequest contextRef */
        contextRef?: (string|null);
    }

    /** Represents an AttestRequest. */
    class AttestRequest implements IAttestRequest {

        /**
         * Constructs a new AttestRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IAttestRequest);

        /** AttestRequest parentId. */
        public parentId: string;

        /** AttestRequest signature. */
        public signature: Uint8Array;

        /** AttestRequest checksum. */
        public checksum: string;

        /** AttestRequest mime. */
        public mime: string;

        /** AttestRequest type. */
        public type: string;

        /** AttestRequest title. */
        public title: string;

        /** AttestRequest lat. */
        public lat: number;

        /** AttestRequest lng. */
        public lng: number;

        /** AttestRequest content. */
        public content: string;

        /** AttestRequest merkleRoot. */
        public merkleRoot: string;

        /** AttestRequest id. */
        public id: string;

        /** AttestRequest event. */
        public event: string;

        /** AttestRequest status. */
        public status: string;

        /** AttestRequest contextRef. */
        public contextRef: string;

        /**
         * Creates a new AttestRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns AttestRequest instance
         */
        public static create(properties?: lukuid.IAttestRequest): lukuid.AttestRequest;

        /**
         * Encodes the specified AttestRequest message. Does not implicitly {@link lukuid.AttestRequest.verify|verify} messages.
         * @param message AttestRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IAttestRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified AttestRequest message, length delimited. Does not implicitly {@link lukuid.AttestRequest.verify|verify} messages.
         * @param message AttestRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IAttestRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an AttestRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns AttestRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.AttestRequest;

        /**
         * Decodes an AttestRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns AttestRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.AttestRequest;

        /**
         * Verifies an AttestRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an AttestRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns AttestRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.AttestRequest;

        /**
         * Creates a plain object from an AttestRequest message. Also converts values to other types if specified.
         * @param message AttestRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.AttestRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this AttestRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for AttestRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a ConfigRequest. */
    interface IConfigRequest {

        /** ConfigRequest name */
        name?: (string|null);

        /** ConfigRequest wifiSsid */
        wifiSsid?: (string|null);

        /** ConfigRequest wifiPassword */
        wifiPassword?: (string|null);

        /** ConfigRequest customHeartbeatUrl */
        customHeartbeatUrl?: (string|null);

        /** ConfigRequest networkParticipationEnabled */
        networkParticipationEnabled?: (boolean|null);

        /** ConfigRequest uploadMode */
        uploadMode?: (lukuid.UploadMode|null);

        /** ConfigRequest uploadDestination */
        uploadDestination?: (string|null);

        /** ConfigRequest uploadAuth */
        uploadAuth?: (lukuid.UploadAuth|null);

        /** ConfigRequest uploadTokenKey */
        uploadTokenKey?: (string|null);

        /** ConfigRequest uploadTokenValue */
        uploadTokenValue?: (string|null);

        /** ConfigRequest uploadTokenType */
        uploadTokenType?: (lukuid.UploadTokenType|null);

        /** ConfigRequest uploadTopic */
        uploadTopic?: (string|null);

        /** ConfigRequest uploadCertificateDer */
        uploadCertificateDer?: (Uint8Array|null);

        /** ConfigRequest uploadCaDer */
        uploadCaDer?: (Uint8Array|null);

        /** ConfigRequest uploadFrequency */
        uploadFrequency?: (number|null);

        /** ConfigRequest autoUpdateEnabled */
        autoUpdateEnabled?: (boolean|null);

        /** ConfigRequest recordInterval */
        recordInterval?: (number|null);
    }

    /** Represents a ConfigRequest. */
    class ConfigRequest implements IConfigRequest {

        /**
         * Constructs a new ConfigRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IConfigRequest);

        /** ConfigRequest name. */
        public name?: (string|null);

        /** ConfigRequest wifiSsid. */
        public wifiSsid?: (string|null);

        /** ConfigRequest wifiPassword. */
        public wifiPassword?: (string|null);

        /** ConfigRequest customHeartbeatUrl. */
        public customHeartbeatUrl?: (string|null);

        /** ConfigRequest networkParticipationEnabled. */
        public networkParticipationEnabled?: (boolean|null);

        /** ConfigRequest uploadMode. */
        public uploadMode?: (lukuid.UploadMode|null);

        /** ConfigRequest uploadDestination. */
        public uploadDestination?: (string|null);

        /** ConfigRequest uploadAuth. */
        public uploadAuth?: (lukuid.UploadAuth|null);

        /** ConfigRequest uploadTokenKey. */
        public uploadTokenKey?: (string|null);

        /** ConfigRequest uploadTokenValue. */
        public uploadTokenValue?: (string|null);

        /** ConfigRequest uploadTokenType. */
        public uploadTokenType?: (lukuid.UploadTokenType|null);

        /** ConfigRequest uploadTopic. */
        public uploadTopic?: (string|null);

        /** ConfigRequest uploadCertificateDer. */
        public uploadCertificateDer?: (Uint8Array|null);

        /** ConfigRequest uploadCaDer. */
        public uploadCaDer?: (Uint8Array|null);

        /** ConfigRequest uploadFrequency. */
        public uploadFrequency?: (number|null);

        /** ConfigRequest autoUpdateEnabled. */
        public autoUpdateEnabled?: (boolean|null);

        /** ConfigRequest recordInterval. */
        public recordInterval?: (number|null);

        /**
         * Creates a new ConfigRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns ConfigRequest instance
         */
        public static create(properties?: lukuid.IConfigRequest): lukuid.ConfigRequest;

        /**
         * Encodes the specified ConfigRequest message. Does not implicitly {@link lukuid.ConfigRequest.verify|verify} messages.
         * @param message ConfigRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IConfigRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified ConfigRequest message, length delimited. Does not implicitly {@link lukuid.ConfigRequest.verify|verify} messages.
         * @param message ConfigRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IConfigRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a ConfigRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns ConfigRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.ConfigRequest;

        /**
         * Decodes a ConfigRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns ConfigRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.ConfigRequest;

        /**
         * Verifies a ConfigRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a ConfigRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns ConfigRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.ConfigRequest;

        /**
         * Creates a plain object from a ConfigRequest message. Also converts values to other types if specified.
         * @param message ConfigRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.ConfigRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this ConfigRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for ConfigRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an OtaBeginRequest. */
    interface IOtaBeginRequest {

        /** OtaBeginRequest size */
        size?: (number|null);

        /** OtaBeginRequest publicKey */
        publicKey?: (Uint8Array|null);

        /** OtaBeginRequest binaryMode */
        binaryMode?: (boolean|null);

        /** OtaBeginRequest updateUid */
        updateUid?: (string|null);

        /** OtaBeginRequest fromVersion */
        fromVersion?: (string|null);

        /** OtaBeginRequest targetVersion */
        targetVersion?: (string|null);

        /** OtaBeginRequest sha256 */
        sha256?: (string|null);

        /** OtaBeginRequest counter */
        counter?: (number|Long|null);

        /** OtaBeginRequest certificateDer */
        certificateDer?: (Uint8Array|null);

        /** OtaBeginRequest intermediateDer */
        intermediateDer?: (Uint8Array|null);

        /** OtaBeginRequest otaStartSignature */
        otaStartSignature?: (Uint8Array|null);
    }

    /** Represents an OtaBeginRequest. */
    class OtaBeginRequest implements IOtaBeginRequest {

        /**
         * Constructs a new OtaBeginRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IOtaBeginRequest);

        /** OtaBeginRequest size. */
        public size: number;

        /** OtaBeginRequest publicKey. */
        public publicKey: Uint8Array;

        /** OtaBeginRequest binaryMode. */
        public binaryMode: boolean;

        /** OtaBeginRequest updateUid. */
        public updateUid: string;

        /** OtaBeginRequest fromVersion. */
        public fromVersion: string;

        /** OtaBeginRequest targetVersion. */
        public targetVersion: string;

        /** OtaBeginRequest sha256. */
        public sha256: string;

        /** OtaBeginRequest counter. */
        public counter: (number|Long);

        /** OtaBeginRequest certificateDer. */
        public certificateDer: Uint8Array;

        /** OtaBeginRequest intermediateDer. */
        public intermediateDer: Uint8Array;

        /** OtaBeginRequest otaStartSignature. */
        public otaStartSignature: Uint8Array;

        /**
         * Creates a new OtaBeginRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns OtaBeginRequest instance
         */
        public static create(properties?: lukuid.IOtaBeginRequest): lukuid.OtaBeginRequest;

        /**
         * Encodes the specified OtaBeginRequest message. Does not implicitly {@link lukuid.OtaBeginRequest.verify|verify} messages.
         * @param message OtaBeginRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IOtaBeginRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified OtaBeginRequest message, length delimited. Does not implicitly {@link lukuid.OtaBeginRequest.verify|verify} messages.
         * @param message OtaBeginRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IOtaBeginRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an OtaBeginRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns OtaBeginRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.OtaBeginRequest;

        /**
         * Decodes an OtaBeginRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns OtaBeginRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.OtaBeginRequest;

        /**
         * Verifies an OtaBeginRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an OtaBeginRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns OtaBeginRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.OtaBeginRequest;

        /**
         * Creates a plain object from an OtaBeginRequest message. Also converts values to other types if specified.
         * @param message OtaBeginRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.OtaBeginRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this OtaBeginRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for OtaBeginRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an OtaDataRequest. */
    interface IOtaDataRequest {

        /** OtaDataRequest data */
        data?: (Uint8Array|null);

        /** OtaDataRequest offset */
        offset?: (number|null);
    }

    /** Represents an OtaDataRequest. */
    class OtaDataRequest implements IOtaDataRequest {

        /**
         * Constructs a new OtaDataRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IOtaDataRequest);

        /** OtaDataRequest data. */
        public data: Uint8Array;

        /** OtaDataRequest offset. */
        public offset: number;

        /**
         * Creates a new OtaDataRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns OtaDataRequest instance
         */
        public static create(properties?: lukuid.IOtaDataRequest): lukuid.OtaDataRequest;

        /**
         * Encodes the specified OtaDataRequest message. Does not implicitly {@link lukuid.OtaDataRequest.verify|verify} messages.
         * @param message OtaDataRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IOtaDataRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified OtaDataRequest message, length delimited. Does not implicitly {@link lukuid.OtaDataRequest.verify|verify} messages.
         * @param message OtaDataRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IOtaDataRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an OtaDataRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns OtaDataRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.OtaDataRequest;

        /**
         * Decodes an OtaDataRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns OtaDataRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.OtaDataRequest;

        /**
         * Verifies an OtaDataRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an OtaDataRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns OtaDataRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.OtaDataRequest;

        /**
         * Creates a plain object from an OtaDataRequest message. Also converts values to other types if specified.
         * @param message OtaDataRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.OtaDataRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this OtaDataRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for OtaDataRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an OtaEndRequest. */
    interface IOtaEndRequest {

        /** OtaEndRequest signature */
        signature?: (Uint8Array|null);
    }

    /** Represents an OtaEndRequest. */
    class OtaEndRequest implements IOtaEndRequest {

        /**
         * Constructs a new OtaEndRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IOtaEndRequest);

        /** OtaEndRequest signature. */
        public signature: Uint8Array;

        /**
         * Creates a new OtaEndRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns OtaEndRequest instance
         */
        public static create(properties?: lukuid.IOtaEndRequest): lukuid.OtaEndRequest;

        /**
         * Encodes the specified OtaEndRequest message. Does not implicitly {@link lukuid.OtaEndRequest.verify|verify} messages.
         * @param message OtaEndRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IOtaEndRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified OtaEndRequest message, length delimited. Does not implicitly {@link lukuid.OtaEndRequest.verify|verify} messages.
         * @param message OtaEndRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IOtaEndRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an OtaEndRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns OtaEndRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.OtaEndRequest;

        /**
         * Decodes an OtaEndRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns OtaEndRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.OtaEndRequest;

        /**
         * Verifies an OtaEndRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an OtaEndRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns OtaEndRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.OtaEndRequest;

        /**
         * Creates a plain object from an OtaEndRequest message. Also converts values to other types if specified.
         * @param message OtaEndRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.OtaEndRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this OtaEndRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for OtaEndRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a SetAttestationRequest. */
    interface ISetAttestationRequest {

        /** SetAttestationRequest dacDer */
        dacDer?: (Uint8Array|null);

        /** SetAttestationRequest manufacturerDer */
        manufacturerDer?: (Uint8Array|null);

        /** SetAttestationRequest signature */
        signature?: (Uint8Array|null);

        /** SetAttestationRequest counter */
        counter?: (number|Long|null);

        /** SetAttestationRequest nonce */
        nonce?: (string|null);

        /** SetAttestationRequest intermediateDer */
        intermediateDer?: (Uint8Array|null);
    }

    /** Represents a SetAttestationRequest. */
    class SetAttestationRequest implements ISetAttestationRequest {

        /**
         * Constructs a new SetAttestationRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ISetAttestationRequest);

        /** SetAttestationRequest dacDer. */
        public dacDer: Uint8Array;

        /** SetAttestationRequest manufacturerDer. */
        public manufacturerDer: Uint8Array;

        /** SetAttestationRequest signature. */
        public signature: Uint8Array;

        /** SetAttestationRequest counter. */
        public counter: (number|Long);

        /** SetAttestationRequest nonce. */
        public nonce: string;

        /** SetAttestationRequest intermediateDer. */
        public intermediateDer: Uint8Array;

        /**
         * Creates a new SetAttestationRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns SetAttestationRequest instance
         */
        public static create(properties?: lukuid.ISetAttestationRequest): lukuid.SetAttestationRequest;

        /**
         * Encodes the specified SetAttestationRequest message. Does not implicitly {@link lukuid.SetAttestationRequest.verify|verify} messages.
         * @param message SetAttestationRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ISetAttestationRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified SetAttestationRequest message, length delimited. Does not implicitly {@link lukuid.SetAttestationRequest.verify|verify} messages.
         * @param message SetAttestationRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ISetAttestationRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a SetAttestationRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns SetAttestationRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.SetAttestationRequest;

        /**
         * Decodes a SetAttestationRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns SetAttestationRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.SetAttestationRequest;

        /**
         * Verifies a SetAttestationRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a SetAttestationRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns SetAttestationRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.SetAttestationRequest;

        /**
         * Creates a plain object from a SetAttestationRequest message. Also converts values to other types if specified.
         * @param message SetAttestationRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.SetAttestationRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this SetAttestationRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for SetAttestationRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a SetHeartbeatRequest. */
    interface ISetHeartbeatRequest {

        /** SetHeartbeatRequest slacDer */
        slacDer?: (Uint8Array|null);

        /** SetHeartbeatRequest heartbeatDer */
        heartbeatDer?: (Uint8Array|null);

        /** SetHeartbeatRequest signature */
        signature?: (Uint8Array|null);

        /** SetHeartbeatRequest timestamp */
        timestamp?: (number|Long|null);

        /** SetHeartbeatRequest intermediateDer */
        intermediateDer?: (Uint8Array|null);
    }

    /** Represents a SetHeartbeatRequest. */
    class SetHeartbeatRequest implements ISetHeartbeatRequest {

        /**
         * Constructs a new SetHeartbeatRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ISetHeartbeatRequest);

        /** SetHeartbeatRequest slacDer. */
        public slacDer: Uint8Array;

        /** SetHeartbeatRequest heartbeatDer. */
        public heartbeatDer: Uint8Array;

        /** SetHeartbeatRequest signature. */
        public signature: Uint8Array;

        /** SetHeartbeatRequest timestamp. */
        public timestamp: (number|Long);

        /** SetHeartbeatRequest intermediateDer. */
        public intermediateDer: Uint8Array;

        /**
         * Creates a new SetHeartbeatRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns SetHeartbeatRequest instance
         */
        public static create(properties?: lukuid.ISetHeartbeatRequest): lukuid.SetHeartbeatRequest;

        /**
         * Encodes the specified SetHeartbeatRequest message. Does not implicitly {@link lukuid.SetHeartbeatRequest.verify|verify} messages.
         * @param message SetHeartbeatRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ISetHeartbeatRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified SetHeartbeatRequest message, length delimited. Does not implicitly {@link lukuid.SetHeartbeatRequest.verify|verify} messages.
         * @param message SetHeartbeatRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ISetHeartbeatRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a SetHeartbeatRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns SetHeartbeatRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.SetHeartbeatRequest;

        /**
         * Decodes a SetHeartbeatRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns SetHeartbeatRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.SetHeartbeatRequest;

        /**
         * Verifies a SetHeartbeatRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a SetHeartbeatRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns SetHeartbeatRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.SetHeartbeatRequest;

        /**
         * Creates a plain object from a SetHeartbeatRequest message. Also converts values to other types if specified.
         * @param message SetHeartbeatRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.SetHeartbeatRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this SetHeartbeatRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for SetHeartbeatRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a SetConfigureRequest. */
    interface ISetConfigureRequest {

        /** SetConfigureRequest configDer */
        configDer?: (Uint8Array|null);

        /** SetConfigureRequest signature */
        signature?: (Uint8Array|null);

        /** SetConfigureRequest certificateDer */
        certificateDer?: (Uint8Array|null);

        /** SetConfigureRequest intermediateDer */
        intermediateDer?: (Uint8Array|null);

        /** SetConfigureRequest counter */
        counter?: (number|Long|null);
    }

    /** Represents a SetConfigureRequest. */
    class SetConfigureRequest implements ISetConfigureRequest {

        /**
         * Constructs a new SetConfigureRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ISetConfigureRequest);

        /** SetConfigureRequest configDer. */
        public configDer: Uint8Array;

        /** SetConfigureRequest signature. */
        public signature: Uint8Array;

        /** SetConfigureRequest certificateDer. */
        public certificateDer: Uint8Array;

        /** SetConfigureRequest intermediateDer. */
        public intermediateDer: Uint8Array;

        /** SetConfigureRequest counter. */
        public counter: (number|Long);

        /**
         * Creates a new SetConfigureRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns SetConfigureRequest instance
         */
        public static create(properties?: lukuid.ISetConfigureRequest): lukuid.SetConfigureRequest;

        /**
         * Encodes the specified SetConfigureRequest message. Does not implicitly {@link lukuid.SetConfigureRequest.verify|verify} messages.
         * @param message SetConfigureRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ISetConfigureRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified SetConfigureRequest message, length delimited. Does not implicitly {@link lukuid.SetConfigureRequest.verify|verify} messages.
         * @param message SetConfigureRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ISetConfigureRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a SetConfigureRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns SetConfigureRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.SetConfigureRequest;

        /**
         * Decodes a SetConfigureRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns SetConfigureRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.SetConfigureRequest;

        /**
         * Verifies a SetConfigureRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a SetConfigureRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns SetConfigureRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.SetConfigureRequest;

        /**
         * Creates a plain object from a SetConfigureRequest message. Also converts values to other types if specified.
         * @param message SetConfigureRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.SetConfigureRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this SetConfigureRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for SetConfigureRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a ScanEnableRequest. */
    interface IScanEnableRequest {

        /** ScanEnableRequest enabled */
        enabled?: (boolean|null);
    }

    /** Represents a ScanEnableRequest. */
    class ScanEnableRequest implements IScanEnableRequest {

        /**
         * Constructs a new ScanEnableRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IScanEnableRequest);

        /** ScanEnableRequest enabled. */
        public enabled: boolean;

        /**
         * Creates a new ScanEnableRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns ScanEnableRequest instance
         */
        public static create(properties?: lukuid.IScanEnableRequest): lukuid.ScanEnableRequest;

        /**
         * Encodes the specified ScanEnableRequest message. Does not implicitly {@link lukuid.ScanEnableRequest.verify|verify} messages.
         * @param message ScanEnableRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IScanEnableRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified ScanEnableRequest message, length delimited. Does not implicitly {@link lukuid.ScanEnableRequest.verify|verify} messages.
         * @param message ScanEnableRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IScanEnableRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a ScanEnableRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns ScanEnableRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.ScanEnableRequest;

        /**
         * Decodes a ScanEnableRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns ScanEnableRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.ScanEnableRequest;

        /**
         * Verifies a ScanEnableRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a ScanEnableRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns ScanEnableRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.ScanEnableRequest;

        /**
         * Creates a plain object from a ScanEnableRequest message. Also converts values to other types if specified.
         * @param message ScanEnableRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.ScanEnableRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this ScanEnableRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for ScanEnableRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a ChallengeRequest. */
    interface IChallengeRequest {

        /** ChallengeRequest token */
        token?: (string|null);
    }

    /** Represents a ChallengeRequest. */
    class ChallengeRequest implements IChallengeRequest {

        /**
         * Constructs a new ChallengeRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IChallengeRequest);

        /** ChallengeRequest token. */
        public token: string;

        /**
         * Creates a new ChallengeRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns ChallengeRequest instance
         */
        public static create(properties?: lukuid.IChallengeRequest): lukuid.ChallengeRequest;

        /**
         * Encodes the specified ChallengeRequest message. Does not implicitly {@link lukuid.ChallengeRequest.verify|verify} messages.
         * @param message ChallengeRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IChallengeRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified ChallengeRequest message, length delimited. Does not implicitly {@link lukuid.ChallengeRequest.verify|verify} messages.
         * @param message ChallengeRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IChallengeRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a ChallengeRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns ChallengeRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.ChallengeRequest;

        /**
         * Decodes a ChallengeRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns ChallengeRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.ChallengeRequest;

        /**
         * Verifies a ChallengeRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a ChallengeRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns ChallengeRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.ChallengeRequest;

        /**
         * Creates a plain object from a ChallengeRequest message. Also converts values to other types if specified.
         * @param message ChallengeRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.ChallengeRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this ChallengeRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for ChallengeRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a CaptureRequest. */
    interface ICaptureRequest {

        /** CaptureRequest token */
        token?: (string|null);
    }

    /** Represents a CaptureRequest. */
    class CaptureRequest implements ICaptureRequest {

        /**
         * Constructs a new CaptureRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ICaptureRequest);

        /** CaptureRequest token. */
        public token: string;

        /**
         * Creates a new CaptureRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns CaptureRequest instance
         */
        public static create(properties?: lukuid.ICaptureRequest): lukuid.CaptureRequest;

        /**
         * Encodes the specified CaptureRequest message. Does not implicitly {@link lukuid.CaptureRequest.verify|verify} messages.
         * @param message CaptureRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ICaptureRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified CaptureRequest message, length delimited. Does not implicitly {@link lukuid.CaptureRequest.verify|verify} messages.
         * @param message CaptureRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ICaptureRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a CaptureRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns CaptureRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.CaptureRequest;

        /**
         * Decodes a CaptureRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns CaptureRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.CaptureRequest;

        /**
         * Verifies a CaptureRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a CaptureRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns CaptureRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.CaptureRequest;

        /**
         * Creates a plain object from a CaptureRequest message. Also converts values to other types if specified.
         * @param message CaptureRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.CaptureRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this CaptureRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for CaptureRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a SealArchiveRequest. */
    interface ISealArchiveRequest {

        /** SealArchiveRequest manifestHash */
        manifestHash?: (string|null);

        /** SealArchiveRequest createdAtUtc */
        createdAtUtc?: (number|Long|null);
    }

    /** Represents a SealArchiveRequest. */
    class SealArchiveRequest implements ISealArchiveRequest {

        /**
         * Constructs a new SealArchiveRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ISealArchiveRequest);

        /** SealArchiveRequest manifestHash. */
        public manifestHash: string;

        /** SealArchiveRequest createdAtUtc. */
        public createdAtUtc: (number|Long);

        /**
         * Creates a new SealArchiveRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns SealArchiveRequest instance
         */
        public static create(properties?: lukuid.ISealArchiveRequest): lukuid.SealArchiveRequest;

        /**
         * Encodes the specified SealArchiveRequest message. Does not implicitly {@link lukuid.SealArchiveRequest.verify|verify} messages.
         * @param message SealArchiveRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ISealArchiveRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified SealArchiveRequest message, length delimited. Does not implicitly {@link lukuid.SealArchiveRequest.verify|verify} messages.
         * @param message SealArchiveRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ISealArchiveRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a SealArchiveRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns SealArchiveRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.SealArchiveRequest;

        /**
         * Decodes a SealArchiveRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns SealArchiveRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.SealArchiveRequest;

        /**
         * Verifies a SealArchiveRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a SealArchiveRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns SealArchiveRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.SealArchiveRequest;

        /**
         * Creates a plain object from a SealArchiveRequest message. Also converts values to other types if specified.
         * @param message SealArchiveRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.SealArchiveRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this SealArchiveRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for SealArchiveRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a SealArchiveResponse. */
    interface ISealArchiveResponse {

        /** SealArchiveResponse deviceId */
        deviceId?: (string|null);

        /** SealArchiveResponse alg */
        alg?: (string|null);

        /** SealArchiveResponse publicKey */
        publicKey?: (Uint8Array|null);

        /** SealArchiveResponse signature */
        signature?: (Uint8Array|null);

        /** SealArchiveResponse createdAtUtc */
        createdAtUtc?: (number|Long|null);
    }

    /** Represents a SealArchiveResponse. */
    class SealArchiveResponse implements ISealArchiveResponse {

        /**
         * Constructs a new SealArchiveResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ISealArchiveResponse);

        /** SealArchiveResponse deviceId. */
        public deviceId: string;

        /** SealArchiveResponse alg. */
        public alg: string;

        /** SealArchiveResponse publicKey. */
        public publicKey: Uint8Array;

        /** SealArchiveResponse signature. */
        public signature: Uint8Array;

        /** SealArchiveResponse createdAtUtc. */
        public createdAtUtc: (number|Long);

        /**
         * Creates a new SealArchiveResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns SealArchiveResponse instance
         */
        public static create(properties?: lukuid.ISealArchiveResponse): lukuid.SealArchiveResponse;

        /**
         * Encodes the specified SealArchiveResponse message. Does not implicitly {@link lukuid.SealArchiveResponse.verify|verify} messages.
         * @param message SealArchiveResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ISealArchiveResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified SealArchiveResponse message, length delimited. Does not implicitly {@link lukuid.SealArchiveResponse.verify|verify} messages.
         * @param message SealArchiveResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ISealArchiveResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a SealArchiveResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns SealArchiveResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.SealArchiveResponse;

        /**
         * Decodes a SealArchiveResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns SealArchiveResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.SealArchiveResponse;

        /**
         * Verifies a SealArchiveResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a SealArchiveResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns SealArchiveResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.SealArchiveResponse;

        /**
         * Creates a plain object from a SealArchiveResponse message. Also converts values to other types if specified.
         * @param message SealArchiveResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.SealArchiveResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this SealArchiveResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for SealArchiveResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a GenerateHeartbeatRequest. */
    interface IGenerateHeartbeatRequest {
    }

    /** Represents a GenerateHeartbeatRequest. */
    class GenerateHeartbeatRequest implements IGenerateHeartbeatRequest {

        /**
         * Constructs a new GenerateHeartbeatRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IGenerateHeartbeatRequest);

        /**
         * Creates a new GenerateHeartbeatRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns GenerateHeartbeatRequest instance
         */
        public static create(properties?: lukuid.IGenerateHeartbeatRequest): lukuid.GenerateHeartbeatRequest;

        /**
         * Encodes the specified GenerateHeartbeatRequest message. Does not implicitly {@link lukuid.GenerateHeartbeatRequest.verify|verify} messages.
         * @param message GenerateHeartbeatRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IGenerateHeartbeatRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified GenerateHeartbeatRequest message, length delimited. Does not implicitly {@link lukuid.GenerateHeartbeatRequest.verify|verify} messages.
         * @param message GenerateHeartbeatRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IGenerateHeartbeatRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a GenerateHeartbeatRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns GenerateHeartbeatRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.GenerateHeartbeatRequest;

        /**
         * Decodes a GenerateHeartbeatRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns GenerateHeartbeatRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.GenerateHeartbeatRequest;

        /**
         * Verifies a GenerateHeartbeatRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a GenerateHeartbeatRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns GenerateHeartbeatRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.GenerateHeartbeatRequest;

        /**
         * Creates a plain object from a GenerateHeartbeatRequest message. Also converts values to other types if specified.
         * @param message GenerateHeartbeatRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.GenerateHeartbeatRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this GenerateHeartbeatRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for GenerateHeartbeatRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a TelemetryRequest. */
    interface ITelemetryRequest {
    }

    /** Represents a TelemetryRequest. */
    class TelemetryRequest implements ITelemetryRequest {

        /**
         * Constructs a new TelemetryRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ITelemetryRequest);

        /**
         * Creates a new TelemetryRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns TelemetryRequest instance
         */
        public static create(properties?: lukuid.ITelemetryRequest): lukuid.TelemetryRequest;

        /**
         * Encodes the specified TelemetryRequest message. Does not implicitly {@link lukuid.TelemetryRequest.verify|verify} messages.
         * @param message TelemetryRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ITelemetryRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified TelemetryRequest message, length delimited. Does not implicitly {@link lukuid.TelemetryRequest.verify|verify} messages.
         * @param message TelemetryRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ITelemetryRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a TelemetryRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns TelemetryRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.TelemetryRequest;

        /**
         * Decodes a TelemetryRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns TelemetryRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.TelemetryRequest;

        /**
         * Verifies a TelemetryRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a TelemetryRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns TelemetryRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.TelemetryRequest;

        /**
         * Creates a plain object from a TelemetryRequest message. Also converts values to other types if specified.
         * @param message TelemetryRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.TelemetryRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this TelemetryRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for TelemetryRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a TelemetryValue. */
    interface ITelemetryValue {

        /** TelemetryValue fval */
        fval?: (number|null);

        /** TelemetryValue sval */
        sval?: (string|null);

        /** TelemetryValue ival */
        ival?: (number|Long|null);

        /** TelemetryValue bval */
        bval?: (boolean|null);
    }

    /** Represents a TelemetryValue. */
    class TelemetryValue implements ITelemetryValue {

        /**
         * Constructs a new TelemetryValue.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ITelemetryValue);

        /** TelemetryValue fval. */
        public fval?: (number|null);

        /** TelemetryValue sval. */
        public sval?: (string|null);

        /** TelemetryValue ival. */
        public ival?: (number|Long|null);

        /** TelemetryValue bval. */
        public bval?: (boolean|null);

        /** TelemetryValue kind. */
        public kind?: ("fval"|"sval"|"ival"|"bval");

        /**
         * Creates a new TelemetryValue instance using the specified properties.
         * @param [properties] Properties to set
         * @returns TelemetryValue instance
         */
        public static create(properties?: lukuid.ITelemetryValue): lukuid.TelemetryValue;

        /**
         * Encodes the specified TelemetryValue message. Does not implicitly {@link lukuid.TelemetryValue.verify|verify} messages.
         * @param message TelemetryValue message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ITelemetryValue, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified TelemetryValue message, length delimited. Does not implicitly {@link lukuid.TelemetryValue.verify|verify} messages.
         * @param message TelemetryValue message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ITelemetryValue, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a TelemetryValue message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns TelemetryValue
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.TelemetryValue;

        /**
         * Decodes a TelemetryValue message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns TelemetryValue
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.TelemetryValue;

        /**
         * Verifies a TelemetryValue message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a TelemetryValue message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns TelemetryValue
         */
        public static fromObject(object: { [k: string]: any }): lukuid.TelemetryValue;

        /**
         * Creates a plain object from a TelemetryValue message. Also converts values to other types if specified.
         * @param message TelemetryValue
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.TelemetryValue, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this TelemetryValue to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for TelemetryValue
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a TelemetryRow. */
    interface ITelemetryRow {

        /** TelemetryRow values */
        values?: (lukuid.ITelemetryValue[]|null);
    }

    /** Represents a TelemetryRow. */
    class TelemetryRow implements ITelemetryRow {

        /**
         * Constructs a new TelemetryRow.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ITelemetryRow);

        /** TelemetryRow values. */
        public values: lukuid.ITelemetryValue[];

        /**
         * Creates a new TelemetryRow instance using the specified properties.
         * @param [properties] Properties to set
         * @returns TelemetryRow instance
         */
        public static create(properties?: lukuid.ITelemetryRow): lukuid.TelemetryRow;

        /**
         * Encodes the specified TelemetryRow message. Does not implicitly {@link lukuid.TelemetryRow.verify|verify} messages.
         * @param message TelemetryRow message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ITelemetryRow, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified TelemetryRow message, length delimited. Does not implicitly {@link lukuid.TelemetryRow.verify|verify} messages.
         * @param message TelemetryRow message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ITelemetryRow, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a TelemetryRow message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns TelemetryRow
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.TelemetryRow;

        /**
         * Decodes a TelemetryRow message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns TelemetryRow
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.TelemetryRow;

        /**
         * Verifies a TelemetryRow message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a TelemetryRow message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns TelemetryRow
         */
        public static fromObject(object: { [k: string]: any }): lukuid.TelemetryRow;

        /**
         * Creates a plain object from a TelemetryRow message. Also converts values to other types if specified.
         * @param message TelemetryRow
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.TelemetryRow, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this TelemetryRow to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for TelemetryRow
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a TelemetryResponse. */
    interface ITelemetryResponse {

        /** TelemetryResponse rows */
        rows?: (lukuid.ITelemetryRow[]|null);

        /** TelemetryResponse signature */
        signature?: (Uint8Array|null);

        /** TelemetryResponse canonicalString */
        canonicalString?: (string|null);

        /** TelemetryResponse telemetryChainVersion */
        telemetryChainVersion?: (number|null);

        /** TelemetryResponse telemetryChainTail */
        telemetryChainTail?: (string|null);

        /** TelemetryResponse rowCount */
        rowCount?: (number|null);
    }

    /** Represents a TelemetryResponse. */
    class TelemetryResponse implements ITelemetryResponse {

        /**
         * Constructs a new TelemetryResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ITelemetryResponse);

        /** TelemetryResponse rows. */
        public rows: lukuid.ITelemetryRow[];

        /** TelemetryResponse signature. */
        public signature?: (Uint8Array|null);

        /** TelemetryResponse canonicalString. */
        public canonicalString?: (string|null);

        /** TelemetryResponse telemetryChainVersion. */
        public telemetryChainVersion?: (number|null);

        /** TelemetryResponse telemetryChainTail. */
        public telemetryChainTail?: (string|null);

        /** TelemetryResponse rowCount. */
        public rowCount?: (number|null);

        /**
         * Creates a new TelemetryResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns TelemetryResponse instance
         */
        public static create(properties?: lukuid.ITelemetryResponse): lukuid.TelemetryResponse;

        /**
         * Encodes the specified TelemetryResponse message. Does not implicitly {@link lukuid.TelemetryResponse.verify|verify} messages.
         * @param message TelemetryResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ITelemetryResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified TelemetryResponse message, length delimited. Does not implicitly {@link lukuid.TelemetryResponse.verify|verify} messages.
         * @param message TelemetryResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ITelemetryResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a TelemetryResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns TelemetryResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.TelemetryResponse;

        /**
         * Decodes a TelemetryResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns TelemetryResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.TelemetryResponse;

        /**
         * Verifies a TelemetryResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a TelemetryResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns TelemetryResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.TelemetryResponse;

        /**
         * Creates a plain object from a TelemetryResponse message. Also converts values to other types if specified.
         * @param message TelemetryResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.TelemetryResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this TelemetryResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for TelemetryResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a GetCertificateRequest. */
    interface IGetCertificateRequest {

        /** GetCertificateRequest name */
        name?: (string|null);
    }

    /** Represents a GetCertificateRequest. */
    class GetCertificateRequest implements IGetCertificateRequest {

        /**
         * Constructs a new GetCertificateRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IGetCertificateRequest);

        /** GetCertificateRequest name. */
        public name: string;

        /**
         * Creates a new GetCertificateRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns GetCertificateRequest instance
         */
        public static create(properties?: lukuid.IGetCertificateRequest): lukuid.GetCertificateRequest;

        /**
         * Encodes the specified GetCertificateRequest message. Does not implicitly {@link lukuid.GetCertificateRequest.verify|verify} messages.
         * @param message GetCertificateRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IGetCertificateRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified GetCertificateRequest message, length delimited. Does not implicitly {@link lukuid.GetCertificateRequest.verify|verify} messages.
         * @param message GetCertificateRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IGetCertificateRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a GetCertificateRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns GetCertificateRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.GetCertificateRequest;

        /**
         * Decodes a GetCertificateRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns GetCertificateRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.GetCertificateRequest;

        /**
         * Verifies a GetCertificateRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a GetCertificateRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns GetCertificateRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.GetCertificateRequest;

        /**
         * Creates a plain object from a GetCertificateRequest message. Also converts values to other types if specified.
         * @param message GetCertificateRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.GetCertificateRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this GetCertificateRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for GetCertificateRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a GetCertificateResponse. */
    interface IGetCertificateResponse {

        /** GetCertificateResponse der */
        der?: (Uint8Array|null);
    }

    /** Represents a GetCertificateResponse. */
    class GetCertificateResponse implements IGetCertificateResponse {

        /**
         * Constructs a new GetCertificateResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IGetCertificateResponse);

        /** GetCertificateResponse der. */
        public der: Uint8Array;

        /**
         * Creates a new GetCertificateResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns GetCertificateResponse instance
         */
        public static create(properties?: lukuid.IGetCertificateResponse): lukuid.GetCertificateResponse;

        /**
         * Encodes the specified GetCertificateResponse message. Does not implicitly {@link lukuid.GetCertificateResponse.verify|verify} messages.
         * @param message GetCertificateResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IGetCertificateResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified GetCertificateResponse message, length delimited. Does not implicitly {@link lukuid.GetCertificateResponse.verify|verify} messages.
         * @param message GetCertificateResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IGetCertificateResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a GetCertificateResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns GetCertificateResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.GetCertificateResponse;

        /**
         * Decodes a GetCertificateResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns GetCertificateResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.GetCertificateResponse;

        /**
         * Verifies a GetCertificateResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a GetCertificateResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns GetCertificateResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.GetCertificateResponse;

        /**
         * Creates a plain object from a GetCertificateResponse message. Also converts values to other types if specified.
         * @param message GetCertificateResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.GetCertificateResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this GetCertificateResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for GetCertificateResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a GetChainRequest. */
    interface IGetChainRequest {

        /** GetChainRequest ref */
        ref?: (string|null);
    }

    /** Represents a GetChainRequest. */
    class GetChainRequest implements IGetChainRequest {

        /**
         * Constructs a new GetChainRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IGetChainRequest);

        /** GetChainRequest ref. */
        public ref: string;

        /**
         * Creates a new GetChainRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns GetChainRequest instance
         */
        public static create(properties?: lukuid.IGetChainRequest): lukuid.GetChainRequest;

        /**
         * Encodes the specified GetChainRequest message. Does not implicitly {@link lukuid.GetChainRequest.verify|verify} messages.
         * @param message GetChainRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IGetChainRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified GetChainRequest message, length delimited. Does not implicitly {@link lukuid.GetChainRequest.verify|verify} messages.
         * @param message GetChainRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IGetChainRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a GetChainRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns GetChainRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.GetChainRequest;

        /**
         * Decodes a GetChainRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns GetChainRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.GetChainRequest;

        /**
         * Verifies a GetChainRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a GetChainRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns GetChainRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.GetChainRequest;

        /**
         * Creates a plain object from a GetChainRequest message. Also converts values to other types if specified.
         * @param message GetChainRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.GetChainRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this GetChainRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for GetChainRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a GetChainResponse. */
    interface IGetChainResponse {

        /** GetChainResponse der */
        der?: (Uint8Array|null);
    }

    /** Represents a GetChainResponse. */
    class GetChainResponse implements IGetChainResponse {

        /**
         * Constructs a new GetChainResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IGetChainResponse);

        /** GetChainResponse der. */
        public der: Uint8Array;

        /**
         * Creates a new GetChainResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns GetChainResponse instance
         */
        public static create(properties?: lukuid.IGetChainResponse): lukuid.GetChainResponse;

        /**
         * Encodes the specified GetChainResponse message. Does not implicitly {@link lukuid.GetChainResponse.verify|verify} messages.
         * @param message GetChainResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IGetChainResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified GetChainResponse message, length delimited. Does not implicitly {@link lukuid.GetChainResponse.verify|verify} messages.
         * @param message GetChainResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IGetChainResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a GetChainResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns GetChainResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.GetChainResponse;

        /**
         * Decodes a GetChainResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns GetChainResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.GetChainResponse;

        /**
         * Verifies a GetChainResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a GetChainResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns GetChainResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.GetChainResponse;

        /**
         * Creates a plain object from a GetChainResponse message. Also converts values to other types if specified.
         * @param message GetChainResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.GetChainResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this GetChainResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for GetChainResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a HistoricalExportEntry. */
    interface IHistoricalExportEntry {

        /** HistoricalExportEntry env */
        env?: (lukuid.IEnvironmentRecord|null);

        /** HistoricalExportEntry scan */
        scan?: (lukuid.IScanRecord|null);

        /** HistoricalExportEntry deviceId */
        deviceId?: (string|null);

        /** HistoricalExportEntry publicKey */
        publicKey?: (Uint8Array|null);

        /** HistoricalExportEntry attestationDacRef */
        attestationDacRef?: (string|null);

        /** HistoricalExportEntry attestationManufacturerRef */
        attestationManufacturerRef?: (string|null);

        /** HistoricalExportEntry attestationIntermediateRef */
        attestationIntermediateRef?: (string|null);

        /** HistoricalExportEntry heartbeatSlacRef */
        heartbeatSlacRef?: (string|null);

        /** HistoricalExportEntry heartbeatRef */
        heartbeatRef?: (string|null);

        /** HistoricalExportEntry heartbeatIntermediateRef */
        heartbeatIntermediateRef?: (string|null);

        /** HistoricalExportEntry attestationRootFingerprint */
        attestationRootFingerprint?: (string|null);

        /** HistoricalExportEntry heartbeatRootFingerprint */
        heartbeatRootFingerprint?: (string|null);
    }

    /** Represents a HistoricalExportEntry. */
    class HistoricalExportEntry implements IHistoricalExportEntry {

        /**
         * Constructs a new HistoricalExportEntry.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IHistoricalExportEntry);

        /** HistoricalExportEntry env. */
        public env?: (lukuid.IEnvironmentRecord|null);

        /** HistoricalExportEntry scan. */
        public scan?: (lukuid.IScanRecord|null);

        /** HistoricalExportEntry deviceId. */
        public deviceId: string;

        /** HistoricalExportEntry publicKey. */
        public publicKey: Uint8Array;

        /** HistoricalExportEntry attestationDacRef. */
        public attestationDacRef: string;

        /** HistoricalExportEntry attestationManufacturerRef. */
        public attestationManufacturerRef: string;

        /** HistoricalExportEntry attestationIntermediateRef. */
        public attestationIntermediateRef: string;

        /** HistoricalExportEntry heartbeatSlacRef. */
        public heartbeatSlacRef: string;

        /** HistoricalExportEntry heartbeatRef. */
        public heartbeatRef: string;

        /** HistoricalExportEntry heartbeatIntermediateRef. */
        public heartbeatIntermediateRef: string;

        /** HistoricalExportEntry attestationRootFingerprint. */
        public attestationRootFingerprint: string;

        /** HistoricalExportEntry heartbeatRootFingerprint. */
        public heartbeatRootFingerprint: string;

        /** HistoricalExportEntry record. */
        public record?: ("env"|"scan");

        /**
         * Creates a new HistoricalExportEntry instance using the specified properties.
         * @param [properties] Properties to set
         * @returns HistoricalExportEntry instance
         */
        public static create(properties?: lukuid.IHistoricalExportEntry): lukuid.HistoricalExportEntry;

        /**
         * Encodes the specified HistoricalExportEntry message. Does not implicitly {@link lukuid.HistoricalExportEntry.verify|verify} messages.
         * @param message HistoricalExportEntry message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IHistoricalExportEntry, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified HistoricalExportEntry message, length delimited. Does not implicitly {@link lukuid.HistoricalExportEntry.verify|verify} messages.
         * @param message HistoricalExportEntry message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IHistoricalExportEntry, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a HistoricalExportEntry message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns HistoricalExportEntry
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.HistoricalExportEntry;

        /**
         * Decodes a HistoricalExportEntry message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns HistoricalExportEntry
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.HistoricalExportEntry;

        /**
         * Verifies a HistoricalExportEntry message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a HistoricalExportEntry message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns HistoricalExportEntry
         */
        public static fromObject(object: { [k: string]: any }): lukuid.HistoricalExportEntry;

        /**
         * Creates a plain object from a HistoricalExportEntry message. Also converts values to other types if specified.
         * @param message HistoricalExportEntry
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.HistoricalExportEntry, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this HistoricalExportEntry to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for HistoricalExportEntry
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a HistoricalExportResponse. */
    interface IHistoricalExportResponse {

        /** HistoricalExportResponse entries */
        entries?: (lukuid.IHistoricalExportEntry[]|null);

        /** HistoricalExportResponse hasMore */
        hasMore?: (boolean|null);
    }

    /** Represents a HistoricalExportResponse. */
    class HistoricalExportResponse implements IHistoricalExportResponse {

        /**
         * Constructs a new HistoricalExportResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IHistoricalExportResponse);

        /** HistoricalExportResponse entries. */
        public entries: lukuid.IHistoricalExportEntry[];

        /** HistoricalExportResponse hasMore. */
        public hasMore: boolean;

        /**
         * Creates a new HistoricalExportResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns HistoricalExportResponse instance
         */
        public static create(properties?: lukuid.IHistoricalExportResponse): lukuid.HistoricalExportResponse;

        /**
         * Encodes the specified HistoricalExportResponse message. Does not implicitly {@link lukuid.HistoricalExportResponse.verify|verify} messages.
         * @param message HistoricalExportResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IHistoricalExportResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified HistoricalExportResponse message, length delimited. Does not implicitly {@link lukuid.HistoricalExportResponse.verify|verify} messages.
         * @param message HistoricalExportResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IHistoricalExportResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a HistoricalExportResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns HistoricalExportResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.HistoricalExportResponse;

        /**
         * Decodes a HistoricalExportResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns HistoricalExportResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.HistoricalExportResponse;

        /**
         * Verifies a HistoricalExportResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a HistoricalExportResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns HistoricalExportResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.HistoricalExportResponse;

        /**
         * Creates a plain object from a HistoricalExportResponse message. Also converts values to other types if specified.
         * @param message HistoricalExportResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.HistoricalExportResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this HistoricalExportResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for HistoricalExportResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a CommandRequest. */
    interface ICommandRequest {

        /** CommandRequest action */
        action?: (string|null);

        /** CommandRequest requestId */
        requestId?: (string|null);

        /** CommandRequest fetch */
        fetch?: (lukuid.IFetchRequest|null);

        /** CommandRequest get */
        get?: (lukuid.IGetRecordRequest|null);

        /** CommandRequest attest */
        attest?: (lukuid.IAttestRequest|null);

        /** CommandRequest config */
        config?: (lukuid.IConfigRequest|null);

        /** CommandRequest otaBegin */
        otaBegin?: (lukuid.IOtaBeginRequest|null);

        /** CommandRequest otaData */
        otaData?: (lukuid.IOtaDataRequest|null);

        /** CommandRequest otaDataV2 */
        otaDataV2?: (lukuid.IOtaEndRequest|null);

        /** CommandRequest setAttestation */
        setAttestation?: (lukuid.ISetAttestationRequest|null);

        /** CommandRequest setHeartbeat */
        setHeartbeat?: (lukuid.ISetHeartbeatRequest|null);

        /** CommandRequest configure */
        configure?: (lukuid.ISetConfigureRequest|null);

        /** CommandRequest scanEnable */
        scanEnable?: (lukuid.IScanEnableRequest|null);

        /** CommandRequest generateHeartbeat */
        generateHeartbeat?: (lukuid.IGenerateHeartbeatRequest|null);

        /** CommandRequest telemetry */
        telemetry?: (lukuid.ITelemetryRequest|null);

        /** CommandRequest getCertificate */
        getCertificate?: (lukuid.IGetCertificateRequest|null);

        /** CommandRequest getChain */
        getChain?: (lukuid.IGetChainRequest|null);

        /** CommandRequest challenge */
        challenge?: (lukuid.IChallengeRequest|null);

        /** CommandRequest capture */
        capture?: (lukuid.ICaptureRequest|null);

        /** CommandRequest sealArchive */
        sealArchive?: (lukuid.ISealArchiveRequest|null);
    }

    /** Represents a CommandRequest. */
    class CommandRequest implements ICommandRequest {

        /**
         * Constructs a new CommandRequest.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ICommandRequest);

        /** CommandRequest action. */
        public action: string;

        /** CommandRequest requestId. */
        public requestId: string;

        /** CommandRequest fetch. */
        public fetch?: (lukuid.IFetchRequest|null);

        /** CommandRequest get. */
        public get?: (lukuid.IGetRecordRequest|null);

        /** CommandRequest attest. */
        public attest?: (lukuid.IAttestRequest|null);

        /** CommandRequest config. */
        public config?: (lukuid.IConfigRequest|null);

        /** CommandRequest otaBegin. */
        public otaBegin?: (lukuid.IOtaBeginRequest|null);

        /** CommandRequest otaData. */
        public otaData?: (lukuid.IOtaDataRequest|null);

        /** CommandRequest otaDataV2. */
        public otaDataV2?: (lukuid.IOtaEndRequest|null);

        /** CommandRequest setAttestation. */
        public setAttestation?: (lukuid.ISetAttestationRequest|null);

        /** CommandRequest setHeartbeat. */
        public setHeartbeat?: (lukuid.ISetHeartbeatRequest|null);

        /** CommandRequest configure. */
        public configure?: (lukuid.ISetConfigureRequest|null);

        /** CommandRequest scanEnable. */
        public scanEnable?: (lukuid.IScanEnableRequest|null);

        /** CommandRequest generateHeartbeat. */
        public generateHeartbeat?: (lukuid.IGenerateHeartbeatRequest|null);

        /** CommandRequest telemetry. */
        public telemetry?: (lukuid.ITelemetryRequest|null);

        /** CommandRequest getCertificate. */
        public getCertificate?: (lukuid.IGetCertificateRequest|null);

        /** CommandRequest getChain. */
        public getChain?: (lukuid.IGetChainRequest|null);

        /** CommandRequest challenge. */
        public challenge?: (lukuid.IChallengeRequest|null);

        /** CommandRequest capture. */
        public capture?: (lukuid.ICaptureRequest|null);

        /** CommandRequest sealArchive. */
        public sealArchive?: (lukuid.ISealArchiveRequest|null);

        /** CommandRequest payload. */
        public payload?: ("fetch"|"get"|"attest"|"config"|"otaBegin"|"otaData"|"otaDataV2"|"setAttestation"|"setHeartbeat"|"configure"|"scanEnable"|"generateHeartbeat"|"telemetry"|"getCertificate"|"getChain"|"challenge"|"capture"|"sealArchive");

        /**
         * Creates a new CommandRequest instance using the specified properties.
         * @param [properties] Properties to set
         * @returns CommandRequest instance
         */
        public static create(properties?: lukuid.ICommandRequest): lukuid.CommandRequest;

        /**
         * Encodes the specified CommandRequest message. Does not implicitly {@link lukuid.CommandRequest.verify|verify} messages.
         * @param message CommandRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ICommandRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified CommandRequest message, length delimited. Does not implicitly {@link lukuid.CommandRequest.verify|verify} messages.
         * @param message CommandRequest message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ICommandRequest, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a CommandRequest message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns CommandRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.CommandRequest;

        /**
         * Decodes a CommandRequest message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns CommandRequest
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.CommandRequest;

        /**
         * Verifies a CommandRequest message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a CommandRequest message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns CommandRequest
         */
        public static fromObject(object: { [k: string]: any }): lukuid.CommandRequest;

        /**
         * Creates a plain object from a CommandRequest message. Also converts values to other types if specified.
         * @param message CommandRequest
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.CommandRequest, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this CommandRequest to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for CommandRequest
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a DeviceInfoResponse. */
    interface IDeviceInfoResponse {

        /** DeviceInfoResponse handshake */
        handshake?: (string|null);

        /** DeviceInfoResponse uptimeMs */
        uptimeMs?: (number|Long|null);

        /** DeviceInfoResponse token */
        token?: (Uint8Array|null);

        /** DeviceInfoResponse battery */
        battery?: (number|null);

        /** DeviceInfoResponse voltage */
        voltage?: (number|null);

        /** DeviceInfoResponse vbus */
        vbus?: (boolean|null);

        /** DeviceInfoResponse counter */
        counter?: (number|null);

        /** DeviceInfoResponse syncRequired */
        syncRequired?: (boolean|null);

        /** DeviceInfoResponse name */
        name?: (string|null);

        /** DeviceInfoResponse id */
        id?: (string|null);

        /** DeviceInfoResponse product */
        product?: (string|null);

        /** DeviceInfoResponse model */
        model?: (string|null);

        /** DeviceInfoResponse firmware */
        firmware?: (string|null);

        /** DeviceInfoResponse revision */
        revision?: (string|null);

        /** DeviceInfoResponse pairing */
        pairing?: (boolean|null);

        /** DeviceInfoResponse customHeartbeatUrl */
        customHeartbeatUrl?: (string|null);

        /** DeviceInfoResponse networkParticipationEnabled */
        networkParticipationEnabled?: (boolean|null);

        /** DeviceInfoResponse managedBy */
        managedBy?: (string|null);

        /** DeviceInfoResponse attestationDacDer */
        attestationDacDer?: (Uint8Array|null);

        /** DeviceInfoResponse attestationManufacturerDer */
        attestationManufacturerDer?: (Uint8Array|null);

        /** DeviceInfoResponse attestationIntermediateDer */
        attestationIntermediateDer?: (Uint8Array|null);

        /** DeviceInfoResponse attestationRootFingerprint */
        attestationRootFingerprint?: (string|null);

        /** DeviceInfoResponse heartbeatSlacDer */
        heartbeatSlacDer?: (Uint8Array|null);

        /** DeviceInfoResponse heartbeatDer */
        heartbeatDer?: (Uint8Array|null);

        /** DeviceInfoResponse heartbeatIntermediateDer */
        heartbeatIntermediateDer?: (Uint8Array|null);

        /** DeviceInfoResponse heartbeatRootFingerprint */
        heartbeatRootFingerprint?: (string|null);

        /** DeviceInfoResponse signature */
        signature?: (Uint8Array|null);

        /** DeviceInfoResponse key */
        key?: (Uint8Array|null);

        /** DeviceInfoResponse uploadMode */
        uploadMode?: (lukuid.UploadMode|null);

        /** DeviceInfoResponse uploadDestination */
        uploadDestination?: (string|null);

        /** DeviceInfoResponse uploadAuth */
        uploadAuth?: (lukuid.UploadAuth|null);

        /** DeviceInfoResponse autoUpdateEnabled */
        autoUpdateEnabled?: (boolean|null);

        /** DeviceInfoResponse alg */
        alg?: (string|null);
    }

    /** Represents a DeviceInfoResponse. */
    class DeviceInfoResponse implements IDeviceInfoResponse {

        /**
         * Constructs a new DeviceInfoResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IDeviceInfoResponse);

        /** DeviceInfoResponse handshake. */
        public handshake: string;

        /** DeviceInfoResponse uptimeMs. */
        public uptimeMs: (number|Long);

        /** DeviceInfoResponse token. */
        public token: Uint8Array;

        /** DeviceInfoResponse battery. */
        public battery: number;

        /** DeviceInfoResponse voltage. */
        public voltage: number;

        /** DeviceInfoResponse vbus. */
        public vbus: boolean;

        /** DeviceInfoResponse counter. */
        public counter: number;

        /** DeviceInfoResponse syncRequired. */
        public syncRequired: boolean;

        /** DeviceInfoResponse name. */
        public name: string;

        /** DeviceInfoResponse id. */
        public id: string;

        /** DeviceInfoResponse product. */
        public product: string;

        /** DeviceInfoResponse model. */
        public model: string;

        /** DeviceInfoResponse firmware. */
        public firmware: string;

        /** DeviceInfoResponse revision. */
        public revision: string;

        /** DeviceInfoResponse pairing. */
        public pairing: boolean;

        /** DeviceInfoResponse customHeartbeatUrl. */
        public customHeartbeatUrl: string;

        /** DeviceInfoResponse networkParticipationEnabled. */
        public networkParticipationEnabled: boolean;

        /** DeviceInfoResponse managedBy. */
        public managedBy: string;

        /** DeviceInfoResponse attestationDacDer. */
        public attestationDacDer: Uint8Array;

        /** DeviceInfoResponse attestationManufacturerDer. */
        public attestationManufacturerDer: Uint8Array;

        /** DeviceInfoResponse attestationIntermediateDer. */
        public attestationIntermediateDer: Uint8Array;

        /** DeviceInfoResponse attestationRootFingerprint. */
        public attestationRootFingerprint: string;

        /** DeviceInfoResponse heartbeatSlacDer. */
        public heartbeatSlacDer: Uint8Array;

        /** DeviceInfoResponse heartbeatDer. */
        public heartbeatDer: Uint8Array;

        /** DeviceInfoResponse heartbeatIntermediateDer. */
        public heartbeatIntermediateDer: Uint8Array;

        /** DeviceInfoResponse heartbeatRootFingerprint. */
        public heartbeatRootFingerprint: string;

        /** DeviceInfoResponse signature. */
        public signature: Uint8Array;

        /** DeviceInfoResponse key. */
        public key: Uint8Array;

        /** DeviceInfoResponse uploadMode. */
        public uploadMode: lukuid.UploadMode;

        /** DeviceInfoResponse uploadDestination. */
        public uploadDestination: string;

        /** DeviceInfoResponse uploadAuth. */
        public uploadAuth: lukuid.UploadAuth;

        /** DeviceInfoResponse autoUpdateEnabled. */
        public autoUpdateEnabled: boolean;

        /** DeviceInfoResponse alg. */
        public alg: string;

        /**
         * Creates a new DeviceInfoResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns DeviceInfoResponse instance
         */
        public static create(properties?: lukuid.IDeviceInfoResponse): lukuid.DeviceInfoResponse;

        /**
         * Encodes the specified DeviceInfoResponse message. Does not implicitly {@link lukuid.DeviceInfoResponse.verify|verify} messages.
         * @param message DeviceInfoResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IDeviceInfoResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified DeviceInfoResponse message, length delimited. Does not implicitly {@link lukuid.DeviceInfoResponse.verify|verify} messages.
         * @param message DeviceInfoResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IDeviceInfoResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a DeviceInfoResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns DeviceInfoResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.DeviceInfoResponse;

        /**
         * Decodes a DeviceInfoResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns DeviceInfoResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.DeviceInfoResponse;

        /**
         * Verifies a DeviceInfoResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a DeviceInfoResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns DeviceInfoResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.DeviceInfoResponse;

        /**
         * Creates a plain object from a DeviceInfoResponse message. Also converts values to other types if specified.
         * @param message DeviceInfoResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.DeviceInfoResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this DeviceInfoResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for DeviceInfoResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a StatusResponse. */
    interface IStatusResponse {

        /** StatusResponse id */
        id?: (string|null);

        /** StatusResponse name */
        name?: (string|null);

        /** StatusResponse publicKey */
        publicKey?: (Uint8Array|null);

        /** StatusResponse batteryHealth */
        batteryHealth?: (number|null);

        /** StatusResponse timestamp */
        timestamp?: (number|Long|null);

        /** StatusResponse hasAttestation */
        hasAttestation?: (boolean|null);

        /** StatusResponse hasHeartbeat */
        hasHeartbeat?: (boolean|null);

        /** StatusResponse needsSync */
        needsSync?: (boolean|null);

        /** StatusResponse product */
        product?: (string|null);

        /** StatusResponse model */
        model?: (string|null);

        /** StatusResponse batteryPercent */
        batteryPercent?: (number|null);
    }

    /** Represents a StatusResponse. */
    class StatusResponse implements IStatusResponse {

        /**
         * Constructs a new StatusResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IStatusResponse);

        /** StatusResponse id. */
        public id: string;

        /** StatusResponse name. */
        public name: string;

        /** StatusResponse publicKey. */
        public publicKey: Uint8Array;

        /** StatusResponse batteryHealth. */
        public batteryHealth: number;

        /** StatusResponse timestamp. */
        public timestamp: (number|Long);

        /** StatusResponse hasAttestation. */
        public hasAttestation: boolean;

        /** StatusResponse hasHeartbeat. */
        public hasHeartbeat: boolean;

        /** StatusResponse needsSync. */
        public needsSync: boolean;

        /** StatusResponse product. */
        public product: string;

        /** StatusResponse model. */
        public model: string;

        /** StatusResponse batteryPercent. */
        public batteryPercent?: (number|null);

        /**
         * Creates a new StatusResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns StatusResponse instance
         */
        public static create(properties?: lukuid.IStatusResponse): lukuid.StatusResponse;

        /**
         * Encodes the specified StatusResponse message. Does not implicitly {@link lukuid.StatusResponse.verify|verify} messages.
         * @param message StatusResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IStatusResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified StatusResponse message, length delimited. Does not implicitly {@link lukuid.StatusResponse.verify|verify} messages.
         * @param message StatusResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IStatusResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a StatusResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns StatusResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.StatusResponse;

        /**
         * Decodes a StatusResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns StatusResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.StatusResponse;

        /**
         * Verifies a StatusResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a StatusResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns StatusResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.StatusResponse;

        /**
         * Creates a plain object from a StatusResponse message. Also converts values to other types if specified.
         * @param message StatusResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.StatusResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this StatusResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for StatusResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a NetworkConfigResponse. */
    interface INetworkConfigResponse {

        /** NetworkConfigResponse wifiSsid */
        wifiSsid?: (string|null);

        /** NetworkConfigResponse wifiPasswordSet */
        wifiPasswordSet?: (boolean|null);

        /** NetworkConfigResponse csr */
        csr?: (Uint8Array|null);

        /** NetworkConfigResponse uploadMode */
        uploadMode?: (lukuid.UploadMode|null);

        /** NetworkConfigResponse uploadDestination */
        uploadDestination?: (string|null);

        /** NetworkConfigResponse uploadAuth */
        uploadAuth?: (lukuid.UploadAuth|null);

        /** NetworkConfigResponse uploadTokenKey */
        uploadTokenKey?: (string|null);

        /** NetworkConfigResponse uploadTokenType */
        uploadTokenType?: (lukuid.UploadTokenType|null);

        /** NetworkConfigResponse uploadTopic */
        uploadTopic?: (string|null);

        /** NetworkConfigResponse uploadFrequency */
        uploadFrequency?: (number|null);

        /** NetworkConfigResponse autoUpdateEnabled */
        autoUpdateEnabled?: (boolean|null);

        /** NetworkConfigResponse recordInterval */
        recordInterval?: (number|null);
    }

    /** Represents a NetworkConfigResponse. */
    class NetworkConfigResponse implements INetworkConfigResponse {

        /**
         * Constructs a new NetworkConfigResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.INetworkConfigResponse);

        /** NetworkConfigResponse wifiSsid. */
        public wifiSsid: string;

        /** NetworkConfigResponse wifiPasswordSet. */
        public wifiPasswordSet: boolean;

        /** NetworkConfigResponse csr. */
        public csr: Uint8Array;

        /** NetworkConfigResponse uploadMode. */
        public uploadMode: lukuid.UploadMode;

        /** NetworkConfigResponse uploadDestination. */
        public uploadDestination: string;

        /** NetworkConfigResponse uploadAuth. */
        public uploadAuth: lukuid.UploadAuth;

        /** NetworkConfigResponse uploadTokenKey. */
        public uploadTokenKey: string;

        /** NetworkConfigResponse uploadTokenType. */
        public uploadTokenType: lukuid.UploadTokenType;

        /** NetworkConfigResponse uploadTopic. */
        public uploadTopic: string;

        /** NetworkConfigResponse uploadFrequency. */
        public uploadFrequency: number;

        /** NetworkConfigResponse autoUpdateEnabled. */
        public autoUpdateEnabled: boolean;

        /** NetworkConfigResponse recordInterval. */
        public recordInterval: number;

        /**
         * Creates a new NetworkConfigResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns NetworkConfigResponse instance
         */
        public static create(properties?: lukuid.INetworkConfigResponse): lukuid.NetworkConfigResponse;

        /**
         * Encodes the specified NetworkConfigResponse message. Does not implicitly {@link lukuid.NetworkConfigResponse.verify|verify} messages.
         * @param message NetworkConfigResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.INetworkConfigResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified NetworkConfigResponse message, length delimited. Does not implicitly {@link lukuid.NetworkConfigResponse.verify|verify} messages.
         * @param message NetworkConfigResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.INetworkConfigResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a NetworkConfigResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns NetworkConfigResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.NetworkConfigResponse;

        /**
         * Decodes a NetworkConfigResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns NetworkConfigResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.NetworkConfigResponse;

        /**
         * Verifies a NetworkConfigResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a NetworkConfigResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns NetworkConfigResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.NetworkConfigResponse;

        /**
         * Creates a plain object from a NetworkConfigResponse message. Also converts values to other types if specified.
         * @param message NetworkConfigResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.NetworkConfigResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this NetworkConfigResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for NetworkConfigResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a RecordMeta. */
    interface IRecordMeta {

        /** RecordMeta timestampUtc */
        timestampUtc?: (number|Long|null);

        /** RecordMeta deviceId */
        deviceId?: (number|null);

        /** RecordMeta id */
        id?: (string|null);
    }

    /** Represents a RecordMeta. */
    class RecordMeta implements IRecordMeta {

        /**
         * Constructs a new RecordMeta.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IRecordMeta);

        /** RecordMeta timestampUtc. */
        public timestampUtc: (number|Long);

        /** RecordMeta deviceId. */
        public deviceId: number;

        /** RecordMeta id. */
        public id: string;

        /**
         * Creates a new RecordMeta instance using the specified properties.
         * @param [properties] Properties to set
         * @returns RecordMeta instance
         */
        public static create(properties?: lukuid.IRecordMeta): lukuid.RecordMeta;

        /**
         * Encodes the specified RecordMeta message. Does not implicitly {@link lukuid.RecordMeta.verify|verify} messages.
         * @param message RecordMeta message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IRecordMeta, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified RecordMeta message, length delimited. Does not implicitly {@link lukuid.RecordMeta.verify|verify} messages.
         * @param message RecordMeta message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IRecordMeta, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a RecordMeta message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns RecordMeta
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.RecordMeta;

        /**
         * Decodes a RecordMeta message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns RecordMeta
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.RecordMeta;

        /**
         * Verifies a RecordMeta message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a RecordMeta message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns RecordMeta
         */
        public static fromObject(object: { [k: string]: any }): lukuid.RecordMeta;

        /**
         * Creates a plain object from a RecordMeta message. Also converts values to other types if specified.
         * @param message RecordMeta
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.RecordMeta, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this RecordMeta to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for RecordMeta
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a ScanRecordMin. */
    interface IScanRecordMin {

        /** ScanRecordMin version */
        version?: (string|null);

        /** ScanRecordMin id */
        id?: (string|null);

        /** ScanRecordMin timestampUtc */
        timestampUtc?: (number|Long|null);

        /** ScanRecordMin tagId */
        tagId?: (string|null);

        /** ScanRecordMin scoreBio */
        scoreBio?: (number|null);

        /** ScanRecordMin scoreAuth */
        scoreAuth?: (number|null);

        /** ScanRecordMin scoreEnv */
        scoreEnv?: (number|null);
    }

    /** Represents a ScanRecordMin. */
    class ScanRecordMin implements IScanRecordMin {

        /**
         * Constructs a new ScanRecordMin.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IScanRecordMin);

        /** ScanRecordMin version. */
        public version: string;

        /** ScanRecordMin id. */
        public id: string;

        /** ScanRecordMin timestampUtc. */
        public timestampUtc: (number|Long);

        /** ScanRecordMin tagId. */
        public tagId: string;

        /** ScanRecordMin scoreBio. */
        public scoreBio: number;

        /** ScanRecordMin scoreAuth. */
        public scoreAuth: number;

        /** ScanRecordMin scoreEnv. */
        public scoreEnv: number;

        /**
         * Creates a new ScanRecordMin instance using the specified properties.
         * @param [properties] Properties to set
         * @returns ScanRecordMin instance
         */
        public static create(properties?: lukuid.IScanRecordMin): lukuid.ScanRecordMin;

        /**
         * Encodes the specified ScanRecordMin message. Does not implicitly {@link lukuid.ScanRecordMin.verify|verify} messages.
         * @param message ScanRecordMin message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IScanRecordMin, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified ScanRecordMin message, length delimited. Does not implicitly {@link lukuid.ScanRecordMin.verify|verify} messages.
         * @param message ScanRecordMin message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IScanRecordMin, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a ScanRecordMin message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns ScanRecordMin
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.ScanRecordMin;

        /**
         * Decodes a ScanRecordMin message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns ScanRecordMin
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.ScanRecordMin;

        /**
         * Verifies a ScanRecordMin message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a ScanRecordMin message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns ScanRecordMin
         */
        public static fromObject(object: { [k: string]: any }): lukuid.ScanRecordMin;

        /**
         * Creates a plain object from a ScanRecordMin message. Also converts values to other types if specified.
         * @param message ScanRecordMin
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.ScanRecordMin, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this ScanRecordMin to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for ScanRecordMin
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an EnvironmentRecordMin. */
    interface IEnvironmentRecordMin {

        /** EnvironmentRecordMin version */
        version?: (string|null);

        /** EnvironmentRecordMin id */
        id?: (string|null);

        /** EnvironmentRecordMin timestampUtc */
        timestampUtc?: (number|Long|null);

        /** EnvironmentRecordMin lux */
        lux?: (lukuid.IMetricValue|null);

        /** EnvironmentRecordMin tempC */
        tempC?: (lukuid.IMetricValue|null);

        /** EnvironmentRecordMin humidityPct */
        humidityPct?: (lukuid.IMetricValue|null);

        /** EnvironmentRecordMin vocRaw */
        vocRaw?: (lukuid.IMetricValue|null);

        /** EnvironmentRecordMin tamper */
        tamper?: (boolean|null);

        /** EnvironmentRecordMin wakeEvent */
        wakeEvent?: (boolean|null);

        /** EnvironmentRecordMin vbusPresent */
        vbusPresent?: (boolean|null);

        /** EnvironmentRecordMin vocIndex */
        vocIndex?: (lukuid.IMetricValue|null);
    }

    /** Represents an EnvironmentRecordMin. */
    class EnvironmentRecordMin implements IEnvironmentRecordMin {

        /**
         * Constructs a new EnvironmentRecordMin.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IEnvironmentRecordMin);

        /** EnvironmentRecordMin version. */
        public version: string;

        /** EnvironmentRecordMin id. */
        public id: string;

        /** EnvironmentRecordMin timestampUtc. */
        public timestampUtc: (number|Long);

        /** EnvironmentRecordMin lux. */
        public lux?: (lukuid.IMetricValue|null);

        /** EnvironmentRecordMin tempC. */
        public tempC?: (lukuid.IMetricValue|null);

        /** EnvironmentRecordMin humidityPct. */
        public humidityPct?: (lukuid.IMetricValue|null);

        /** EnvironmentRecordMin vocRaw. */
        public vocRaw?: (lukuid.IMetricValue|null);

        /** EnvironmentRecordMin tamper. */
        public tamper: boolean;

        /** EnvironmentRecordMin wakeEvent. */
        public wakeEvent: boolean;

        /** EnvironmentRecordMin vbusPresent. */
        public vbusPresent: boolean;

        /** EnvironmentRecordMin vocIndex. */
        public vocIndex?: (lukuid.IMetricValue|null);

        /**
         * Creates a new EnvironmentRecordMin instance using the specified properties.
         * @param [properties] Properties to set
         * @returns EnvironmentRecordMin instance
         */
        public static create(properties?: lukuid.IEnvironmentRecordMin): lukuid.EnvironmentRecordMin;

        /**
         * Encodes the specified EnvironmentRecordMin message. Does not implicitly {@link lukuid.EnvironmentRecordMin.verify|verify} messages.
         * @param message EnvironmentRecordMin message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IEnvironmentRecordMin, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified EnvironmentRecordMin message, length delimited. Does not implicitly {@link lukuid.EnvironmentRecordMin.verify|verify} messages.
         * @param message EnvironmentRecordMin message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IEnvironmentRecordMin, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an EnvironmentRecordMin message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns EnvironmentRecordMin
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.EnvironmentRecordMin;

        /**
         * Decodes an EnvironmentRecordMin message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns EnvironmentRecordMin
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.EnvironmentRecordMin;

        /**
         * Verifies an EnvironmentRecordMin message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an EnvironmentRecordMin message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns EnvironmentRecordMin
         */
        public static fromObject(object: { [k: string]: any }): lukuid.EnvironmentRecordMin;

        /**
         * Creates a plain object from an EnvironmentRecordMin message. Also converts values to other types if specified.
         * @param message EnvironmentRecordMin
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.EnvironmentRecordMin, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this EnvironmentRecordMin to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for EnvironmentRecordMin
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a DataEntry. */
    interface IDataEntry {

        /** DataEntry scanMin */
        scanMin?: (lukuid.IScanRecordMin|null);

        /** DataEntry environmentMin */
        environmentMin?: (lukuid.IEnvironmentRecordMin|null);
    }

    /** Represents a DataEntry. */
    class DataEntry implements IDataEntry {

        /**
         * Constructs a new DataEntry.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IDataEntry);

        /** DataEntry scanMin. */
        public scanMin?: (lukuid.IScanRecordMin|null);

        /** DataEntry environmentMin. */
        public environmentMin?: (lukuid.IEnvironmentRecordMin|null);

        /** DataEntry minRecord. */
        public minRecord?: ("scanMin"|"environmentMin");

        /**
         * Creates a new DataEntry instance using the specified properties.
         * @param [properties] Properties to set
         * @returns DataEntry instance
         */
        public static create(properties?: lukuid.IDataEntry): lukuid.DataEntry;

        /**
         * Encodes the specified DataEntry message. Does not implicitly {@link lukuid.DataEntry.verify|verify} messages.
         * @param message DataEntry message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IDataEntry, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified DataEntry message, length delimited. Does not implicitly {@link lukuid.DataEntry.verify|verify} messages.
         * @param message DataEntry message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IDataEntry, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a DataEntry message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns DataEntry
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.DataEntry;

        /**
         * Decodes a DataEntry message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns DataEntry
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.DataEntry;

        /**
         * Verifies a DataEntry message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a DataEntry message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns DataEntry
         */
        public static fromObject(object: { [k: string]: any }): lukuid.DataEntry;

        /**
         * Creates a plain object from a DataEntry message. Also converts values to other types if specified.
         * @param message DataEntry
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.DataEntry, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this DataEntry to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for DataEntry
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a FetchResponse. */
    interface IFetchResponse {

        /** FetchResponse data */
        data?: (lukuid.IDataEntry[]|null);
    }

    /** Represents a FetchResponse. */
    class FetchResponse implements IFetchResponse {

        /**
         * Constructs a new FetchResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IFetchResponse);

        /** FetchResponse data. */
        public data: lukuid.IDataEntry[];

        /**
         * Creates a new FetchResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns FetchResponse instance
         */
        public static create(properties?: lukuid.IFetchResponse): lukuid.FetchResponse;

        /**
         * Encodes the specified FetchResponse message. Does not implicitly {@link lukuid.FetchResponse.verify|verify} messages.
         * @param message FetchResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IFetchResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified FetchResponse message, length delimited. Does not implicitly {@link lukuid.FetchResponse.verify|verify} messages.
         * @param message FetchResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IFetchResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a FetchResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns FetchResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.FetchResponse;

        /**
         * Decodes a FetchResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns FetchResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.FetchResponse;

        /**
         * Verifies a FetchResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a FetchResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns FetchResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.FetchResponse;

        /**
         * Creates a plain object from a FetchResponse message. Also converts values to other types if specified.
         * @param message FetchResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.FetchResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this FetchResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for FetchResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a ScanPayload. */
    interface IScanPayload {

        /** ScanPayload ctr */
        ctr?: (number|Long|null);

        /** ScanPayload id */
        id?: (string|null);

        /** ScanPayload timestampUtc */
        timestampUtc?: (number|Long|null);

        /** ScanPayload uptimeUs */
        uptimeUs?: (number|Long|null);

        /** ScanPayload temperatureC */
        temperatureC?: (number|null);

        /** ScanPayload nonce */
        nonce?: (string|null);

        /** ScanPayload firmware */
        firmware?: (string|null);

        /** ScanPayload genesisHash */
        genesisHash?: (string|null);

        /** ScanPayload tmp */
        tmp?: (number|null);

        /** ScanPayload hum */
        hum?: (number|null);

        /** ScanPayload rssi */
        rssi?: (number|null);

        /** ScanPayload jit */
        jit?: (number|null);

        /** ScanPayload lat */
        lat?: (number|null);

        /** ScanPayload dur */
        dur?: (number|null);

        /** ScanPayload vSag */
        vSag?: (number|null);

        /** ScanPayload vAvg */
        vAvg?: (number|null);

        /** ScanPayload pCnt */
        pCnt?: (number|null);

        /** ScanPayload avgDur */
        avgDur?: (number|null);

        /** ScanPayload scSync */
        scSync?: (number|null);

        /** ScanPayload upTimeM */
        upTimeM?: (number|null);

        /** ScanPayload vDrop */
        vDrop?: (number|null);

        /** ScanPayload rssiStd */
        rssiStd?: (number|null);

        /** ScanPayload vbus */
        vbus?: (number|null);

        /** ScanPayload clkVar */
        clkVar?: (number|null);

        /** ScanPayload drift */
        drift?: (number|null);

        /** ScanPayload hdxHistoCsv */
        hdxHistoCsv?: (string|null);

        /** ScanPayload scoreBio */
        scoreBio?: (number|null);

        /** ScanPayload scoreAuth */
        scoreAuth?: (number|null);

        /** ScanPayload scoreEnv */
        scoreEnv?: (number|null);

        /** ScanPayload metricsKeys */
        metricsKeys?: (string|null);

        /** ScanPayload scanVersion */
        scanVersion?: (string|null);

        /** ScanPayload countryCode */
        countryCode?: (number|null);

        /** ScanPayload tagPrefix */
        tagPrefix?: (string|null);

        /** ScanPayload tagCountry */
        tagCountry?: (string|null);

        /** ScanPayload profile */
        profile?: (string|null);

        /** ScanPayload protocol */
        protocol?: (string|null);

        /** ScanPayload metricsCsv */
        metricsCsv?: (string|null);
    }

    /** Represents a ScanPayload. */
    class ScanPayload implements IScanPayload {

        /**
         * Constructs a new ScanPayload.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IScanPayload);

        /** ScanPayload ctr. */
        public ctr: (number|Long);

        /** ScanPayload id. */
        public id: string;

        /** ScanPayload timestampUtc. */
        public timestampUtc: (number|Long);

        /** ScanPayload uptimeUs. */
        public uptimeUs: (number|Long);

        /** ScanPayload temperatureC. */
        public temperatureC: number;

        /** ScanPayload nonce. */
        public nonce: string;

        /** ScanPayload firmware. */
        public firmware: string;

        /** ScanPayload genesisHash. */
        public genesisHash: string;

        /** ScanPayload tmp. */
        public tmp: number;

        /** ScanPayload hum. */
        public hum: number;

        /** ScanPayload rssi. */
        public rssi: number;

        /** ScanPayload jit. */
        public jit: number;

        /** ScanPayload lat. */
        public lat: number;

        /** ScanPayload dur. */
        public dur: number;

        /** ScanPayload vSag. */
        public vSag: number;

        /** ScanPayload vAvg. */
        public vAvg: number;

        /** ScanPayload pCnt. */
        public pCnt: number;

        /** ScanPayload avgDur. */
        public avgDur: number;

        /** ScanPayload scSync. */
        public scSync: number;

        /** ScanPayload upTimeM. */
        public upTimeM: number;

        /** ScanPayload vDrop. */
        public vDrop: number;

        /** ScanPayload rssiStd. */
        public rssiStd: number;

        /** ScanPayload vbus. */
        public vbus: number;

        /** ScanPayload clkVar. */
        public clkVar: number;

        /** ScanPayload drift. */
        public drift: number;

        /** ScanPayload hdxHistoCsv. */
        public hdxHistoCsv: string;

        /** ScanPayload scoreBio. */
        public scoreBio: number;

        /** ScanPayload scoreAuth. */
        public scoreAuth: number;

        /** ScanPayload scoreEnv. */
        public scoreEnv: number;

        /** ScanPayload metricsKeys. */
        public metricsKeys: string;

        /** ScanPayload scanVersion. */
        public scanVersion: string;

        /** ScanPayload countryCode. */
        public countryCode: number;

        /** ScanPayload tagPrefix. */
        public tagPrefix: string;

        /** ScanPayload tagCountry. */
        public tagCountry: string;

        /** ScanPayload profile. */
        public profile: string;

        /** ScanPayload protocol. */
        public protocol: string;

        /** ScanPayload metricsCsv. */
        public metricsCsv: string;

        /**
         * Creates a new ScanPayload instance using the specified properties.
         * @param [properties] Properties to set
         * @returns ScanPayload instance
         */
        public static create(properties?: lukuid.IScanPayload): lukuid.ScanPayload;

        /**
         * Encodes the specified ScanPayload message. Does not implicitly {@link lukuid.ScanPayload.verify|verify} messages.
         * @param message ScanPayload message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IScanPayload, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified ScanPayload message, length delimited. Does not implicitly {@link lukuid.ScanPayload.verify|verify} messages.
         * @param message ScanPayload message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IScanPayload, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a ScanPayload message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns ScanPayload
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.ScanPayload;

        /**
         * Decodes a ScanPayload message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns ScanPayload
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.ScanPayload;

        /**
         * Verifies a ScanPayload message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a ScanPayload message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns ScanPayload
         */
        public static fromObject(object: { [k: string]: any }): lukuid.ScanPayload;

        /**
         * Creates a plain object from a ScanPayload message. Also converts values to other types if specified.
         * @param message ScanPayload
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.ScanPayload, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this ScanPayload to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for ScanPayload
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a DeviceInfo. */
    interface IDeviceInfo {

        /** DeviceInfo deviceId */
        deviceId?: (string|null);

        /** DeviceInfo publicKey */
        publicKey?: (Uint8Array|null);
    }

    /** Represents a DeviceInfo. */
    class DeviceInfo implements IDeviceInfo {

        /**
         * Constructs a new DeviceInfo.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IDeviceInfo);

        /** DeviceInfo deviceId. */
        public deviceId: string;

        /** DeviceInfo publicKey. */
        public publicKey: Uint8Array;

        /**
         * Creates a new DeviceInfo instance using the specified properties.
         * @param [properties] Properties to set
         * @returns DeviceInfo instance
         */
        public static create(properties?: lukuid.IDeviceInfo): lukuid.DeviceInfo;

        /**
         * Encodes the specified DeviceInfo message. Does not implicitly {@link lukuid.DeviceInfo.verify|verify} messages.
         * @param message DeviceInfo message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IDeviceInfo, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified DeviceInfo message, length delimited. Does not implicitly {@link lukuid.DeviceInfo.verify|verify} messages.
         * @param message DeviceInfo message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IDeviceInfo, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a DeviceInfo message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns DeviceInfo
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.DeviceInfo;

        /**
         * Decodes a DeviceInfo message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns DeviceInfo
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.DeviceInfo;

        /**
         * Verifies a DeviceInfo message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a DeviceInfo message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns DeviceInfo
         */
        public static fromObject(object: { [k: string]: any }): lukuid.DeviceInfo;

        /**
         * Creates a plain object from a DeviceInfo message. Also converts values to other types if specified.
         * @param message DeviceInfo
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.DeviceInfo, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this DeviceInfo to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for DeviceInfo
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a ManufacturerInfo. */
    interface IManufacturerInfo {

        /** ManufacturerInfo signature */
        signature?: (Uint8Array|null);

        /** ManufacturerInfo publicKey */
        publicKey?: (Uint8Array|null);
    }

    /** Represents a ManufacturerInfo. */
    class ManufacturerInfo implements IManufacturerInfo {

        /**
         * Constructs a new ManufacturerInfo.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IManufacturerInfo);

        /** ManufacturerInfo signature. */
        public signature: Uint8Array;

        /** ManufacturerInfo publicKey. */
        public publicKey: Uint8Array;

        /**
         * Creates a new ManufacturerInfo instance using the specified properties.
         * @param [properties] Properties to set
         * @returns ManufacturerInfo instance
         */
        public static create(properties?: lukuid.IManufacturerInfo): lukuid.ManufacturerInfo;

        /**
         * Encodes the specified ManufacturerInfo message. Does not implicitly {@link lukuid.ManufacturerInfo.verify|verify} messages.
         * @param message ManufacturerInfo message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IManufacturerInfo, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified ManufacturerInfo message, length delimited. Does not implicitly {@link lukuid.ManufacturerInfo.verify|verify} messages.
         * @param message ManufacturerInfo message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IManufacturerInfo, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a ManufacturerInfo message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns ManufacturerInfo
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.ManufacturerInfo;

        /**
         * Decodes a ManufacturerInfo message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns ManufacturerInfo
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.ManufacturerInfo;

        /**
         * Verifies a ManufacturerInfo message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a ManufacturerInfo message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns ManufacturerInfo
         */
        public static fromObject(object: { [k: string]: any }): lukuid.ManufacturerInfo;

        /**
         * Creates a plain object from a ManufacturerInfo message. Also converts values to other types if specified.
         * @param message ManufacturerInfo
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.ManufacturerInfo, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this ManufacturerInfo to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for ManufacturerInfo
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an Identity. */
    interface IIdentity {

        /** Identity identityVersion */
        identityVersion?: (number|Long|null);

        /** Identity dacSerial */
        dacSerial?: (string|null);

        /** Identity slacSerial */
        slacSerial?: (string|null);

        /** Identity lastSyncUtc */
        lastSyncUtc?: (number|Long|null);

        /** Identity dacDer */
        dacDer?: (Uint8Array|null);

        /** Identity slacDer */
        slacDer?: (Uint8Array|null);

        /** Identity attestationManufacturerDer */
        attestationManufacturerDer?: (Uint8Array|null);

        /** Identity attestationIntermediateDer */
        attestationIntermediateDer?: (Uint8Array|null);

        /** Identity attestationRootFingerprint */
        attestationRootFingerprint?: (string|null);

        /** Identity heartbeatDer */
        heartbeatDer?: (Uint8Array|null);

        /** Identity heartbeatIntermediateDer */
        heartbeatIntermediateDer?: (Uint8Array|null);

        /** Identity heartbeatRootFingerprint */
        heartbeatRootFingerprint?: (string|null);

        /** Identity alg */
        alg?: (string|null);

        /** Identity dacSignature */
        dacSignature?: (Uint8Array|null);

        /** Identity heartbeatSignature */
        heartbeatSignature?: (Uint8Array|null);
    }

    /** Represents an Identity. */
    class Identity implements IIdentity {

        /**
         * Constructs a new Identity.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IIdentity);

        /** Identity identityVersion. */
        public identityVersion: (number|Long);

        /** Identity dacSerial. */
        public dacSerial: string;

        /** Identity slacSerial. */
        public slacSerial: string;

        /** Identity lastSyncUtc. */
        public lastSyncUtc: (number|Long);

        /** Identity dacDer. */
        public dacDer: Uint8Array;

        /** Identity slacDer. */
        public slacDer: Uint8Array;

        /** Identity attestationManufacturerDer. */
        public attestationManufacturerDer: Uint8Array;

        /** Identity attestationIntermediateDer. */
        public attestationIntermediateDer: Uint8Array;

        /** Identity attestationRootFingerprint. */
        public attestationRootFingerprint: string;

        /** Identity heartbeatDer. */
        public heartbeatDer: Uint8Array;

        /** Identity heartbeatIntermediateDer. */
        public heartbeatIntermediateDer: Uint8Array;

        /** Identity heartbeatRootFingerprint. */
        public heartbeatRootFingerprint: string;

        /** Identity alg. */
        public alg: string;

        /** Identity dacSignature. */
        public dacSignature: Uint8Array;

        /** Identity heartbeatSignature. */
        public heartbeatSignature: Uint8Array;

        /**
         * Creates a new Identity instance using the specified properties.
         * @param [properties] Properties to set
         * @returns Identity instance
         */
        public static create(properties?: lukuid.IIdentity): lukuid.Identity;

        /**
         * Encodes the specified Identity message. Does not implicitly {@link lukuid.Identity.verify|verify} messages.
         * @param message Identity message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IIdentity, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified Identity message, length delimited. Does not implicitly {@link lukuid.Identity.verify|verify} messages.
         * @param message Identity message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IIdentity, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an Identity message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns Identity
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.Identity;

        /**
         * Decodes an Identity message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns Identity
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.Identity;

        /**
         * Verifies an Identity message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an Identity message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns Identity
         */
        public static fromObject(object: { [k: string]: any }): lukuid.Identity;

        /**
         * Creates a plain object from an Identity message. Also converts values to other types if specified.
         * @param message Identity
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.Identity, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this Identity to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for Identity
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an Attachment. */
    interface IAttachment {

        /** Attachment signature */
        signature?: (Uint8Array|null);

        /** Attachment checksum */
        checksum?: (string|null);

        /** Attachment timestampUtc */
        timestampUtc?: (number|Long|null);

        /** Attachment mime */
        mime?: (string|null);

        /** Attachment externalIdentity */
        externalIdentity?: (lukuid.IExternalIdentity|null);

        /** Attachment type */
        type?: (string|null);

        /** Attachment title */
        title?: (string|null);

        /** Attachment lat */
        lat?: (number|null);

        /** Attachment lng */
        lng?: (number|null);

        /** Attachment content */
        content?: (string|null);

        /** Attachment merkleRoot */
        merkleRoot?: (string|null);

        /** Attachment alg */
        alg?: (string|null);
    }

    /** Represents an Attachment. */
    class Attachment implements IAttachment {

        /**
         * Constructs a new Attachment.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IAttachment);

        /** Attachment signature. */
        public signature: Uint8Array;

        /** Attachment checksum. */
        public checksum: string;

        /** Attachment timestampUtc. */
        public timestampUtc: (number|Long);

        /** Attachment mime. */
        public mime: string;

        /** Attachment externalIdentity. */
        public externalIdentity?: (lukuid.IExternalIdentity|null);

        /** Attachment type. */
        public type: string;

        /** Attachment title. */
        public title: string;

        /** Attachment lat. */
        public lat: number;

        /** Attachment lng. */
        public lng: number;

        /** Attachment content. */
        public content: string;

        /** Attachment merkleRoot. */
        public merkleRoot: string;

        /** Attachment alg. */
        public alg: string;

        /**
         * Creates a new Attachment instance using the specified properties.
         * @param [properties] Properties to set
         * @returns Attachment instance
         */
        public static create(properties?: lukuid.IAttachment): lukuid.Attachment;

        /**
         * Encodes the specified Attachment message. Does not implicitly {@link lukuid.Attachment.verify|verify} messages.
         * @param message Attachment message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IAttachment, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified Attachment message, length delimited. Does not implicitly {@link lukuid.Attachment.verify|verify} messages.
         * @param message Attachment message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IAttachment, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an Attachment message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns Attachment
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.Attachment;

        /**
         * Decodes an Attachment message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns Attachment
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.Attachment;

        /**
         * Verifies an Attachment message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an Attachment message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns Attachment
         */
        public static fromObject(object: { [k: string]: any }): lukuid.Attachment;

        /**
         * Creates a plain object from an Attachment message. Also converts values to other types if specified.
         * @param message Attachment
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.Attachment, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this Attachment to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for Attachment
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an ExternalIdentity. */
    interface IExternalIdentity {

        /** ExternalIdentity endorserId */
        endorserId?: (string|null);

        /** ExternalIdentity rootFingerprint */
        rootFingerprint?: (string|null);

        /** ExternalIdentity certChainDer */
        certChainDer?: (Uint8Array[]|null);

        /** ExternalIdentity signature */
        signature?: (Uint8Array|null);
    }

    /** Represents an ExternalIdentity. */
    class ExternalIdentity implements IExternalIdentity {

        /**
         * Constructs a new ExternalIdentity.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IExternalIdentity);

        /** ExternalIdentity endorserId. */
        public endorserId: string;

        /** ExternalIdentity rootFingerprint. */
        public rootFingerprint: string;

        /** ExternalIdentity certChainDer. */
        public certChainDer: Uint8Array[];

        /** ExternalIdentity signature. */
        public signature: Uint8Array;

        /**
         * Creates a new ExternalIdentity instance using the specified properties.
         * @param [properties] Properties to set
         * @returns ExternalIdentity instance
         */
        public static create(properties?: lukuid.IExternalIdentity): lukuid.ExternalIdentity;

        /**
         * Encodes the specified ExternalIdentity message. Does not implicitly {@link lukuid.ExternalIdentity.verify|verify} messages.
         * @param message ExternalIdentity message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IExternalIdentity, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified ExternalIdentity message, length delimited. Does not implicitly {@link lukuid.ExternalIdentity.verify|verify} messages.
         * @param message ExternalIdentity message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IExternalIdentity, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an ExternalIdentity message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns ExternalIdentity
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.ExternalIdentity;

        /**
         * Decodes an ExternalIdentity message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns ExternalIdentity
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.ExternalIdentity;

        /**
         * Verifies an ExternalIdentity message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an ExternalIdentity message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns ExternalIdentity
         */
        public static fromObject(object: { [k: string]: any }): lukuid.ExternalIdentity;

        /**
         * Creates a plain object from an ExternalIdentity message. Also converts values to other types if specified.
         * @param message ExternalIdentity
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.ExternalIdentity, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this ExternalIdentity to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for ExternalIdentity
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an AttachmentRecord. */
    interface IAttachmentRecord {

        /** AttachmentRecord version */
        version?: (string|null);

        /** AttachmentRecord id */
        id?: (string|null);

        /** AttachmentRecord parentId */
        parentId?: (string|null);

        /** AttachmentRecord signature */
        signature?: (Uint8Array|null);

        /** AttachmentRecord parentSignature */
        parentSignature?: (Uint8Array|null);

        /** AttachmentRecord checksum */
        checksum?: (string|null);

        /** AttachmentRecord timestampUtc */
        timestampUtc?: (number|Long|null);

        /** AttachmentRecord mime */
        mime?: (string|null);

        /** AttachmentRecord type */
        type?: (string|null);

        /** AttachmentRecord title */
        title?: (string|null);

        /** AttachmentRecord lat */
        lat?: (number|null);

        /** AttachmentRecord lng */
        lng?: (number|null);

        /** AttachmentRecord content */
        content?: (string|null);

        /** AttachmentRecord merkleRoot */
        merkleRoot?: (string|null);

        /** AttachmentRecord alg */
        alg?: (string|null);

        /** AttachmentRecord externalIdentity */
        externalIdentity?: (lukuid.IExternalIdentity|null);

        /** AttachmentRecord event */
        event?: (string|null);

        /** AttachmentRecord canonicalString */
        canonicalString?: (string|null);

        /** AttachmentRecord status */
        status?: (string|null);

        /** AttachmentRecord contextRef */
        contextRef?: (string|null);

        /** AttachmentRecord firmware */
        firmware?: (string|null);
    }

    /** Represents an AttachmentRecord. */
    class AttachmentRecord implements IAttachmentRecord {

        /**
         * Constructs a new AttachmentRecord.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IAttachmentRecord);

        /** AttachmentRecord version. */
        public version: string;

        /** AttachmentRecord id. */
        public id: string;

        /** AttachmentRecord parentId. */
        public parentId: string;

        /** AttachmentRecord signature. */
        public signature: Uint8Array;

        /** AttachmentRecord parentSignature. */
        public parentSignature: Uint8Array;

        /** AttachmentRecord checksum. */
        public checksum: string;

        /** AttachmentRecord timestampUtc. */
        public timestampUtc: (number|Long);

        /** AttachmentRecord mime. */
        public mime: string;

        /** AttachmentRecord type. */
        public type: string;

        /** AttachmentRecord title. */
        public title: string;

        /** AttachmentRecord lat. */
        public lat: number;

        /** AttachmentRecord lng. */
        public lng: number;

        /** AttachmentRecord content. */
        public content: string;

        /** AttachmentRecord merkleRoot. */
        public merkleRoot: string;

        /** AttachmentRecord alg. */
        public alg: string;

        /** AttachmentRecord externalIdentity. */
        public externalIdentity?: (lukuid.IExternalIdentity|null);

        /** AttachmentRecord event. */
        public event: string;

        /** AttachmentRecord canonicalString. */
        public canonicalString: string;

        /** AttachmentRecord status. */
        public status: string;

        /** AttachmentRecord contextRef. */
        public contextRef: string;

        /** AttachmentRecord firmware. */
        public firmware: string;

        /**
         * Creates a new AttachmentRecord instance using the specified properties.
         * @param [properties] Properties to set
         * @returns AttachmentRecord instance
         */
        public static create(properties?: lukuid.IAttachmentRecord): lukuid.AttachmentRecord;

        /**
         * Encodes the specified AttachmentRecord message. Does not implicitly {@link lukuid.AttachmentRecord.verify|verify} messages.
         * @param message AttachmentRecord message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IAttachmentRecord, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified AttachmentRecord message, length delimited. Does not implicitly {@link lukuid.AttachmentRecord.verify|verify} messages.
         * @param message AttachmentRecord message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IAttachmentRecord, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an AttachmentRecord message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns AttachmentRecord
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.AttachmentRecord;

        /**
         * Decodes an AttachmentRecord message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns AttachmentRecord
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.AttachmentRecord;

        /**
         * Verifies an AttachmentRecord message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an AttachmentRecord message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns AttachmentRecord
         */
        public static fromObject(object: { [k: string]: any }): lukuid.AttachmentRecord;

        /**
         * Creates a plain object from an AttachmentRecord message. Also converts values to other types if specified.
         * @param message AttachmentRecord
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.AttachmentRecord, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this AttachmentRecord to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for AttachmentRecord
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a ScanRecord. */
    interface IScanRecord {

        /** ScanRecord version */
        version?: (string|null);

        /** ScanRecord id */
        id?: (string|null);

        /** ScanRecord signature */
        signature?: (Uint8Array|null);

        /** ScanRecord previousSignature */
        previousSignature?: (Uint8Array|null);

        /** ScanRecord canonicalString */
        canonicalString?: (string|null);

        /** ScanRecord payload */
        payload?: (lukuid.IScanPayload|null);

        /** ScanRecord device */
        device?: (lukuid.IDeviceInfo|null);

        /** ScanRecord manufacturer */
        manufacturer?: (lukuid.IManufacturerInfo|null);

        /** ScanRecord attachments */
        attachments?: (lukuid.IAttachment[]|null);

        /** ScanRecord identity */
        identity?: (lukuid.IIdentity|null);

        /** ScanRecord alg */
        alg?: (string|null);
    }

    /** Represents a ScanRecord. */
    class ScanRecord implements IScanRecord {

        /**
         * Constructs a new ScanRecord.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IScanRecord);

        /** ScanRecord version. */
        public version: string;

        /** ScanRecord id. */
        public id: string;

        /** ScanRecord signature. */
        public signature: Uint8Array;

        /** ScanRecord previousSignature. */
        public previousSignature: Uint8Array;

        /** ScanRecord canonicalString. */
        public canonicalString: string;

        /** ScanRecord payload. */
        public payload?: (lukuid.IScanPayload|null);

        /** ScanRecord device. */
        public device?: (lukuid.IDeviceInfo|null);

        /** ScanRecord manufacturer. */
        public manufacturer?: (lukuid.IManufacturerInfo|null);

        /** ScanRecord attachments. */
        public attachments: lukuid.IAttachment[];

        /** ScanRecord identity. */
        public identity?: (lukuid.IIdentity|null);

        /** ScanRecord alg. */
        public alg: string;

        /**
         * Creates a new ScanRecord instance using the specified properties.
         * @param [properties] Properties to set
         * @returns ScanRecord instance
         */
        public static create(properties?: lukuid.IScanRecord): lukuid.ScanRecord;

        /**
         * Encodes the specified ScanRecord message. Does not implicitly {@link lukuid.ScanRecord.verify|verify} messages.
         * @param message ScanRecord message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IScanRecord, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified ScanRecord message, length delimited. Does not implicitly {@link lukuid.ScanRecord.verify|verify} messages.
         * @param message ScanRecord message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IScanRecord, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a ScanRecord message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns ScanRecord
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.ScanRecord;

        /**
         * Decodes a ScanRecord message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns ScanRecord
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.ScanRecord;

        /**
         * Verifies a ScanRecord message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a ScanRecord message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns ScanRecord
         */
        public static fromObject(object: { [k: string]: any }): lukuid.ScanRecord;

        /**
         * Creates a plain object from a ScanRecord message. Also converts values to other types if specified.
         * @param message ScanRecord
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.ScanRecord, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this ScanRecord to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for ScanRecord
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of an EnvironmentPayload. */
    interface IEnvironmentPayload {

        /** EnvironmentPayload ctr */
        ctr?: (number|Long|null);

        /** EnvironmentPayload timestampUtc */
        timestampUtc?: (number|Long|null);

        /** EnvironmentPayload uptimeUs */
        uptimeUs?: (number|Long|null);

        /** EnvironmentPayload nonce */
        nonce?: (string|null);

        /** EnvironmentPayload firmware */
        firmware?: (string|null);

        /** EnvironmentPayload lux */
        lux?: (number|null);

        /** EnvironmentPayload tempC */
        tempC?: (number|null);

        /** EnvironmentPayload humidityPct */
        humidityPct?: (number|null);

        /** EnvironmentPayload pressureHpa */
        pressureHpa?: (number|null);

        /** EnvironmentPayload vocRaw */
        vocRaw?: (number|null);

        /** EnvironmentPayload accelG */
        accelG?: (lukuid.EnvironmentPayload.IAccel|null);

        /** EnvironmentPayload tamper */
        tamper?: (boolean|null);

        /** EnvironmentPayload wakeEvent */
        wakeEvent?: (boolean|null);

        /** EnvironmentPayload vbusPresent */
        vbusPresent?: (boolean|null);

        /** EnvironmentPayload genesisHash */
        genesisHash?: (string|null);

        /** EnvironmentPayload batteryPercent */
        batteryPercent?: (number|null);

        /** EnvironmentPayload initialTempC */
        initialTempC?: (number|null);

        /** EnvironmentPayload vbus */
        vbus?: (number|null);

        /** EnvironmentPayload clkVar */
        clkVar?: (number|null);

        /** EnvironmentPayload drift */
        drift?: (number|null);

        /** EnvironmentPayload vocIndex */
        vocIndex?: (number|null);

        /** EnvironmentPayload gpsLat */
        gpsLat?: (number|null);

        /** EnvironmentPayload gpsLng */
        gpsLng?: (number|null);

        /** EnvironmentPayload gpsAccuracyM */
        gpsAccuracyM?: (number|null);

        /** EnvironmentPayload gpsAltitudeM */
        gpsAltitudeM?: (number|null);

        /** EnvironmentPayload gpsSpeedMps */
        gpsSpeedMps?: (number|null);

        /** EnvironmentPayload gpsHeadingDeg */
        gpsHeadingDeg?: (number|null);

        /** EnvironmentPayload gpsSatellites */
        gpsSatellites?: (number|null);

        /** EnvironmentPayload gpsFixQuality */
        gpsFixQuality?: (number|null);

        /** EnvironmentPayload mobileNetwork */
        mobileNetwork?: (string|null);

        /** EnvironmentPayload mobileRadio */
        mobileRadio?: (string|null);

        /** EnvironmentPayload mobileOperator */
        mobileOperator?: (string|null);

        /** EnvironmentPayload mobileMcc */
        mobileMcc?: (string|null);

        /** EnvironmentPayload mobileMnc */
        mobileMnc?: (string|null);

        /** EnvironmentPayload mobileLac */
        mobileLac?: (string|null);

        /** EnvironmentPayload mobileCellId */
        mobileCellId?: (string|null);

        /** EnvironmentPayload mobileRssiDbm */
        mobileRssiDbm?: (number|null);

        /** EnvironmentPayload mobileRsrpDbm */
        mobileRsrpDbm?: (number|null);

        /** EnvironmentPayload mobileRsrqDb */
        mobileRsrqDb?: (number|null);

        /** EnvironmentPayload mobileSinrDb */
        mobileSinrDb?: (number|null);

        /** EnvironmentPayload mobileRoaming */
        mobileRoaming?: (boolean|null);
    }

    /** Represents an EnvironmentPayload. */
    class EnvironmentPayload implements IEnvironmentPayload {

        /**
         * Constructs a new EnvironmentPayload.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IEnvironmentPayload);

        /** EnvironmentPayload ctr. */
        public ctr: (number|Long);

        /** EnvironmentPayload timestampUtc. */
        public timestampUtc: (number|Long);

        /** EnvironmentPayload uptimeUs. */
        public uptimeUs: (number|Long);

        /** EnvironmentPayload nonce. */
        public nonce: string;

        /** EnvironmentPayload firmware. */
        public firmware: string;

        /** EnvironmentPayload lux. */
        public lux: number;

        /** EnvironmentPayload tempC. */
        public tempC: number;

        /** EnvironmentPayload humidityPct. */
        public humidityPct: number;

        /** EnvironmentPayload pressureHpa. */
        public pressureHpa: number;

        /** EnvironmentPayload vocRaw. */
        public vocRaw?: (number|null);

        /** EnvironmentPayload accelG. */
        public accelG?: (lukuid.EnvironmentPayload.IAccel|null);

        /** EnvironmentPayload tamper. */
        public tamper: boolean;

        /** EnvironmentPayload wakeEvent. */
        public wakeEvent: boolean;

        /** EnvironmentPayload vbusPresent. */
        public vbusPresent: boolean;

        /** EnvironmentPayload genesisHash. */
        public genesisHash: string;

        /** EnvironmentPayload batteryPercent. */
        public batteryPercent: number;

        /** EnvironmentPayload initialTempC. */
        public initialTempC?: (number|null);

        /** EnvironmentPayload vbus. */
        public vbus: number;

        /** EnvironmentPayload clkVar. */
        public clkVar: number;

        /** EnvironmentPayload drift. */
        public drift: number;

        /** EnvironmentPayload vocIndex. */
        public vocIndex?: (number|null);

        /** EnvironmentPayload gpsLat. */
        public gpsLat?: (number|null);

        /** EnvironmentPayload gpsLng. */
        public gpsLng?: (number|null);

        /** EnvironmentPayload gpsAccuracyM. */
        public gpsAccuracyM?: (number|null);

        /** EnvironmentPayload gpsAltitudeM. */
        public gpsAltitudeM?: (number|null);

        /** EnvironmentPayload gpsSpeedMps. */
        public gpsSpeedMps?: (number|null);

        /** EnvironmentPayload gpsHeadingDeg. */
        public gpsHeadingDeg?: (number|null);

        /** EnvironmentPayload gpsSatellites. */
        public gpsSatellites?: (number|null);

        /** EnvironmentPayload gpsFixQuality. */
        public gpsFixQuality?: (number|null);

        /** EnvironmentPayload mobileNetwork. */
        public mobileNetwork?: (string|null);

        /** EnvironmentPayload mobileRadio. */
        public mobileRadio?: (string|null);

        /** EnvironmentPayload mobileOperator. */
        public mobileOperator?: (string|null);

        /** EnvironmentPayload mobileMcc. */
        public mobileMcc?: (string|null);

        /** EnvironmentPayload mobileMnc. */
        public mobileMnc?: (string|null);

        /** EnvironmentPayload mobileLac. */
        public mobileLac?: (string|null);

        /** EnvironmentPayload mobileCellId. */
        public mobileCellId?: (string|null);

        /** EnvironmentPayload mobileRssiDbm. */
        public mobileRssiDbm?: (number|null);

        /** EnvironmentPayload mobileRsrpDbm. */
        public mobileRsrpDbm?: (number|null);

        /** EnvironmentPayload mobileRsrqDb. */
        public mobileRsrqDb?: (number|null);

        /** EnvironmentPayload mobileSinrDb. */
        public mobileSinrDb?: (number|null);

        /** EnvironmentPayload mobileRoaming. */
        public mobileRoaming?: (boolean|null);

        /**
         * Creates a new EnvironmentPayload instance using the specified properties.
         * @param [properties] Properties to set
         * @returns EnvironmentPayload instance
         */
        public static create(properties?: lukuid.IEnvironmentPayload): lukuid.EnvironmentPayload;

        /**
         * Encodes the specified EnvironmentPayload message. Does not implicitly {@link lukuid.EnvironmentPayload.verify|verify} messages.
         * @param message EnvironmentPayload message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IEnvironmentPayload, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified EnvironmentPayload message, length delimited. Does not implicitly {@link lukuid.EnvironmentPayload.verify|verify} messages.
         * @param message EnvironmentPayload message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IEnvironmentPayload, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an EnvironmentPayload message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns EnvironmentPayload
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.EnvironmentPayload;

        /**
         * Decodes an EnvironmentPayload message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns EnvironmentPayload
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.EnvironmentPayload;

        /**
         * Verifies an EnvironmentPayload message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an EnvironmentPayload message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns EnvironmentPayload
         */
        public static fromObject(object: { [k: string]: any }): lukuid.EnvironmentPayload;

        /**
         * Creates a plain object from an EnvironmentPayload message. Also converts values to other types if specified.
         * @param message EnvironmentPayload
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.EnvironmentPayload, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this EnvironmentPayload to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for EnvironmentPayload
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    namespace EnvironmentPayload {

        /** Properties of an Accel. */
        interface IAccel {

            /** Accel x */
            x?: (number|null);

            /** Accel y */
            y?: (number|null);

            /** Accel z */
            z?: (number|null);
        }

        /** Represents an Accel. */
        class Accel implements IAccel {

            /**
             * Constructs a new Accel.
             * @param [properties] Properties to set
             */
            constructor(properties?: lukuid.EnvironmentPayload.IAccel);

            /** Accel x. */
            public x: number;

            /** Accel y. */
            public y: number;

            /** Accel z. */
            public z: number;

            /**
             * Creates a new Accel instance using the specified properties.
             * @param [properties] Properties to set
             * @returns Accel instance
             */
            public static create(properties?: lukuid.EnvironmentPayload.IAccel): lukuid.EnvironmentPayload.Accel;

            /**
             * Encodes the specified Accel message. Does not implicitly {@link lukuid.EnvironmentPayload.Accel.verify|verify} messages.
             * @param message Accel message or plain object to encode
             * @param [writer] Writer to encode to
             * @returns Writer
             */
            public static encode(message: lukuid.EnvironmentPayload.IAccel, writer?: $protobuf.Writer): $protobuf.Writer;

            /**
             * Encodes the specified Accel message, length delimited. Does not implicitly {@link lukuid.EnvironmentPayload.Accel.verify|verify} messages.
             * @param message Accel message or plain object to encode
             * @param [writer] Writer to encode to
             * @returns Writer
             */
            public static encodeDelimited(message: lukuid.EnvironmentPayload.IAccel, writer?: $protobuf.Writer): $protobuf.Writer;

            /**
             * Decodes an Accel message from the specified reader or buffer.
             * @param reader Reader or buffer to decode from
             * @param [length] Message length if known beforehand
             * @returns Accel
             * @throws {Error} If the payload is not a reader or valid buffer
             * @throws {$protobuf.util.ProtocolError} If required fields are missing
             */
            public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.EnvironmentPayload.Accel;

            /**
             * Decodes an Accel message from the specified reader or buffer, length delimited.
             * @param reader Reader or buffer to decode from
             * @returns Accel
             * @throws {Error} If the payload is not a reader or valid buffer
             * @throws {$protobuf.util.ProtocolError} If required fields are missing
             */
            public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.EnvironmentPayload.Accel;

            /**
             * Verifies an Accel message.
             * @param message Plain object to verify
             * @returns `null` if valid, otherwise the reason why it is not
             */
            public static verify(message: { [k: string]: any }): (string|null);

            /**
             * Creates an Accel message from a plain object. Also converts values to their respective internal types.
             * @param object Plain object
             * @returns Accel
             */
            public static fromObject(object: { [k: string]: any }): lukuid.EnvironmentPayload.Accel;

            /**
             * Creates a plain object from an Accel message. Also converts values to other types if specified.
             * @param message Accel
             * @param [options] Conversion options
             * @returns Plain object
             */
            public static toObject(message: lukuid.EnvironmentPayload.Accel, options?: $protobuf.IConversionOptions): { [k: string]: any };

            /**
             * Converts this Accel to JSON.
             * @returns JSON object
             */
            public toJSON(): { [k: string]: any };

            /**
             * Gets the default type url for Accel
             * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
             * @returns The default type url
             */
            public static getTypeUrl(typeUrlPrefix?: string): string;
        }
    }

    /** Properties of an EnvironmentRecord. */
    interface IEnvironmentRecord {

        /** EnvironmentRecord version */
        version?: (string|null);

        /** EnvironmentRecord id */
        id?: (string|null);

        /** EnvironmentRecord signature */
        signature?: (Uint8Array|null);

        /** EnvironmentRecord previousSignature */
        previousSignature?: (Uint8Array|null);

        /** EnvironmentRecord canonicalString */
        canonicalString?: (string|null);

        /** EnvironmentRecord payload */
        payload?: (lukuid.IEnvironmentPayload|null);

        /** EnvironmentRecord device */
        device?: (lukuid.IDeviceInfo|null);

        /** EnvironmentRecord attachments */
        attachments?: (lukuid.IAttachment[]|null);

        /** EnvironmentRecord identity */
        identity?: (lukuid.IIdentity|null);

        /** EnvironmentRecord alg */
        alg?: (string|null);
    }

    /** Represents an EnvironmentRecord. */
    class EnvironmentRecord implements IEnvironmentRecord {

        /**
         * Constructs a new EnvironmentRecord.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IEnvironmentRecord);

        /** EnvironmentRecord version. */
        public version: string;

        /** EnvironmentRecord id. */
        public id: string;

        /** EnvironmentRecord signature. */
        public signature: Uint8Array;

        /** EnvironmentRecord previousSignature. */
        public previousSignature: Uint8Array;

        /** EnvironmentRecord canonicalString. */
        public canonicalString: string;

        /** EnvironmentRecord payload. */
        public payload?: (lukuid.IEnvironmentPayload|null);

        /** EnvironmentRecord device. */
        public device?: (lukuid.IDeviceInfo|null);

        /** EnvironmentRecord attachments. */
        public attachments: lukuid.IAttachment[];

        /** EnvironmentRecord identity. */
        public identity?: (lukuid.IIdentity|null);

        /** EnvironmentRecord alg. */
        public alg: string;

        /**
         * Creates a new EnvironmentRecord instance using the specified properties.
         * @param [properties] Properties to set
         * @returns EnvironmentRecord instance
         */
        public static create(properties?: lukuid.IEnvironmentRecord): lukuid.EnvironmentRecord;

        /**
         * Encodes the specified EnvironmentRecord message. Does not implicitly {@link lukuid.EnvironmentRecord.verify|verify} messages.
         * @param message EnvironmentRecord message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IEnvironmentRecord, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified EnvironmentRecord message, length delimited. Does not implicitly {@link lukuid.EnvironmentRecord.verify|verify} messages.
         * @param message EnvironmentRecord message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IEnvironmentRecord, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes an EnvironmentRecord message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns EnvironmentRecord
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.EnvironmentRecord;

        /**
         * Decodes an EnvironmentRecord message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns EnvironmentRecord
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.EnvironmentRecord;

        /**
         * Verifies an EnvironmentRecord message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates an EnvironmentRecord message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns EnvironmentRecord
         */
        public static fromObject(object: { [k: string]: any }): lukuid.EnvironmentRecord;

        /**
         * Creates a plain object from an EnvironmentRecord message. Also converts values to other types if specified.
         * @param message EnvironmentRecord
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.EnvironmentRecord, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this EnvironmentRecord to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for EnvironmentRecord
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a RecordBatch. */
    interface IRecordBatch {

        /** RecordBatch attestationDacDer */
        attestationDacDer?: (Uint8Array|null);

        /** RecordBatch attestationManufacturerDer */
        attestationManufacturerDer?: (Uint8Array|null);

        /** RecordBatch attestationIntermediateDer */
        attestationIntermediateDer?: (Uint8Array|null);

        /** RecordBatch heartbeatSlacDer */
        heartbeatSlacDer?: (Uint8Array|null);

        /** RecordBatch heartbeatDer */
        heartbeatDer?: (Uint8Array|null);

        /** RecordBatch heartbeatIntermediateDer */
        heartbeatIntermediateDer?: (Uint8Array|null);

        /** RecordBatch device */
        device?: (lukuid.IDeviceInfo|null);

        /** RecordBatch environmentRecords */
        environmentRecords?: (lukuid.IEnvironmentRecord[]|null);

        /** RecordBatch scanRecords */
        scanRecords?: (lukuid.IScanRecord[]|null);

        /** RecordBatch attachmentRecords */
        attachmentRecords?: (lukuid.IAttachmentRecord[]|null);

        /** RecordBatch attestationRootFingerprint */
        attestationRootFingerprint?: (string|null);

        /** RecordBatch heartbeatRootFingerprint */
        heartbeatRootFingerprint?: (string|null);
    }

    /** Represents a RecordBatch. */
    class RecordBatch implements IRecordBatch {

        /**
         * Constructs a new RecordBatch.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IRecordBatch);

        /** RecordBatch attestationDacDer. */
        public attestationDacDer: Uint8Array;

        /** RecordBatch attestationManufacturerDer. */
        public attestationManufacturerDer: Uint8Array;

        /** RecordBatch attestationIntermediateDer. */
        public attestationIntermediateDer: Uint8Array;

        /** RecordBatch heartbeatSlacDer. */
        public heartbeatSlacDer: Uint8Array;

        /** RecordBatch heartbeatDer. */
        public heartbeatDer: Uint8Array;

        /** RecordBatch heartbeatIntermediateDer. */
        public heartbeatIntermediateDer: Uint8Array;

        /** RecordBatch device. */
        public device?: (lukuid.IDeviceInfo|null);

        /** RecordBatch environmentRecords. */
        public environmentRecords: lukuid.IEnvironmentRecord[];

        /** RecordBatch scanRecords. */
        public scanRecords: lukuid.IScanRecord[];

        /** RecordBatch attachmentRecords. */
        public attachmentRecords: lukuid.IAttachmentRecord[];

        /** RecordBatch attestationRootFingerprint. */
        public attestationRootFingerprint: string;

        /** RecordBatch heartbeatRootFingerprint. */
        public heartbeatRootFingerprint: string;

        /**
         * Creates a new RecordBatch instance using the specified properties.
         * @param [properties] Properties to set
         * @returns RecordBatch instance
         */
        public static create(properties?: lukuid.IRecordBatch): lukuid.RecordBatch;

        /**
         * Encodes the specified RecordBatch message. Does not implicitly {@link lukuid.RecordBatch.verify|verify} messages.
         * @param message RecordBatch message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IRecordBatch, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified RecordBatch message, length delimited. Does not implicitly {@link lukuid.RecordBatch.verify|verify} messages.
         * @param message RecordBatch message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IRecordBatch, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a RecordBatch message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns RecordBatch
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.RecordBatch;

        /**
         * Decodes a RecordBatch message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns RecordBatch
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.RecordBatch;

        /**
         * Verifies a RecordBatch message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a RecordBatch message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns RecordBatch
         */
        public static fromObject(object: { [k: string]: any }): lukuid.RecordBatch;

        /**
         * Creates a plain object from a RecordBatch message. Also converts values to other types if specified.
         * @param message RecordBatch
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.RecordBatch, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this RecordBatch to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for RecordBatch
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a RecordBatches. */
    interface IRecordBatches {

        /** RecordBatches batches */
        batches?: (lukuid.IRecordBatch[]|null);
    }

    /** Represents a RecordBatches. */
    class RecordBatches implements IRecordBatches {

        /**
         * Constructs a new RecordBatches.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IRecordBatches);

        /** RecordBatches batches. */
        public batches: lukuid.IRecordBatch[];

        /**
         * Creates a new RecordBatches instance using the specified properties.
         * @param [properties] Properties to set
         * @returns RecordBatches instance
         */
        public static create(properties?: lukuid.IRecordBatches): lukuid.RecordBatches;

        /**
         * Encodes the specified RecordBatches message. Does not implicitly {@link lukuid.RecordBatches.verify|verify} messages.
         * @param message RecordBatches message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IRecordBatches, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified RecordBatches message, length delimited. Does not implicitly {@link lukuid.RecordBatches.verify|verify} messages.
         * @param message RecordBatches message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IRecordBatches, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a RecordBatches message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns RecordBatches
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.RecordBatches;

        /**
         * Decodes a RecordBatches message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns RecordBatches
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.RecordBatches;

        /**
         * Verifies a RecordBatches message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a RecordBatches message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns RecordBatches
         */
        public static fromObject(object: { [k: string]: any }): lukuid.RecordBatches;

        /**
         * Creates a plain object from a RecordBatches message. Also converts values to other types if specified.
         * @param message RecordBatches
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.RecordBatches, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this RecordBatches to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for RecordBatches
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a FullRecordResponse. */
    interface IFullRecordResponse {

        /** FullRecordResponse id */
        id?: (string|null);

        /** FullRecordResponse scanFull */
        scanFull?: (lukuid.IScanRecord|null);

        /** FullRecordResponse environmentFull */
        environmentFull?: (lukuid.IEnvironmentRecord|null);
    }

    /** Represents a FullRecordResponse. */
    class FullRecordResponse implements IFullRecordResponse {

        /**
         * Constructs a new FullRecordResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IFullRecordResponse);

        /** FullRecordResponse id. */
        public id: string;

        /** FullRecordResponse scanFull. */
        public scanFull?: (lukuid.IScanRecord|null);

        /** FullRecordResponse environmentFull. */
        public environmentFull?: (lukuid.IEnvironmentRecord|null);

        /** FullRecordResponse fullRecord. */
        public fullRecord?: ("scanFull"|"environmentFull");

        /**
         * Creates a new FullRecordResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns FullRecordResponse instance
         */
        public static create(properties?: lukuid.IFullRecordResponse): lukuid.FullRecordResponse;

        /**
         * Encodes the specified FullRecordResponse message. Does not implicitly {@link lukuid.FullRecordResponse.verify|verify} messages.
         * @param message FullRecordResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IFullRecordResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified FullRecordResponse message, length delimited. Does not implicitly {@link lukuid.FullRecordResponse.verify|verify} messages.
         * @param message FullRecordResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IFullRecordResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a FullRecordResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns FullRecordResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.FullRecordResponse;

        /**
         * Decodes a FullRecordResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns FullRecordResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.FullRecordResponse;

        /**
         * Verifies a FullRecordResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a FullRecordResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns FullRecordResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.FullRecordResponse;

        /**
         * Creates a plain object from a FullRecordResponse message. Also converts values to other types if specified.
         * @param message FullRecordResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.FullRecordResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this FullRecordResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for FullRecordResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a HeartbeatInitResponse. */
    interface IHeartbeatInitResponse {

        /** HeartbeatInitResponse signatureB64 */
        signatureB64?: (string|null);

        /** HeartbeatInitResponse csrPem */
        csrPem?: (string|null);

        /** HeartbeatInitResponse attestationB64 */
        attestationB64?: (string|null);

        /** HeartbeatInitResponse counter */
        counter?: (number|Long|null);

        /** HeartbeatInitResponse lastSyncBucket */
        lastSyncBucket?: (number|Long|null);

        /** HeartbeatInitResponse latestTimestamp */
        latestTimestamp?: (number|Long|null);

        /** HeartbeatInitResponse currentTimestamp */
        currentTimestamp?: (number|Long|null);

        /** HeartbeatInitResponse lastIntermediateSerial */
        lastIntermediateSerial?: (string|null);

        /** HeartbeatInitResponse lastSlacSerial */
        lastSlacSerial?: (string|null);

        /** HeartbeatInitResponse alg */
        alg?: (string|null);
    }

    /** Represents a HeartbeatInitResponse. */
    class HeartbeatInitResponse implements IHeartbeatInitResponse {

        /**
         * Constructs a new HeartbeatInitResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.IHeartbeatInitResponse);

        /** HeartbeatInitResponse signatureB64. */
        public signatureB64: string;

        /** HeartbeatInitResponse csrPem. */
        public csrPem: string;

        /** HeartbeatInitResponse attestationB64. */
        public attestationB64: string;

        /** HeartbeatInitResponse counter. */
        public counter: (number|Long);

        /** HeartbeatInitResponse lastSyncBucket. */
        public lastSyncBucket: (number|Long);

        /** HeartbeatInitResponse latestTimestamp. */
        public latestTimestamp: (number|Long);

        /** HeartbeatInitResponse currentTimestamp. */
        public currentTimestamp: (number|Long);

        /** HeartbeatInitResponse lastIntermediateSerial. */
        public lastIntermediateSerial: string;

        /** HeartbeatInitResponse lastSlacSerial. */
        public lastSlacSerial: string;

        /** HeartbeatInitResponse alg. */
        public alg: string;

        /**
         * Creates a new HeartbeatInitResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns HeartbeatInitResponse instance
         */
        public static create(properties?: lukuid.IHeartbeatInitResponse): lukuid.HeartbeatInitResponse;

        /**
         * Encodes the specified HeartbeatInitResponse message. Does not implicitly {@link lukuid.HeartbeatInitResponse.verify|verify} messages.
         * @param message HeartbeatInitResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.IHeartbeatInitResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified HeartbeatInitResponse message, length delimited. Does not implicitly {@link lukuid.HeartbeatInitResponse.verify|verify} messages.
         * @param message HeartbeatInitResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.IHeartbeatInitResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a HeartbeatInitResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns HeartbeatInitResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.HeartbeatInitResponse;

        /**
         * Decodes a HeartbeatInitResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns HeartbeatInitResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.HeartbeatInitResponse;

        /**
         * Verifies a HeartbeatInitResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a HeartbeatInitResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns HeartbeatInitResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.HeartbeatInitResponse;

        /**
         * Creates a plain object from a HeartbeatInitResponse message. Also converts values to other types if specified.
         * @param message HeartbeatInitResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.HeartbeatInitResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this HeartbeatInitResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for HeartbeatInitResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }

    /** Properties of a CommandResponse. */
    interface ICommandResponse {

        /** CommandResponse action */
        action?: (string|null);

        /** CommandResponse requestId */
        requestId?: (string|null);

        /** CommandResponse status */
        status?: (lukuid.Status|null);

        /** CommandResponse success */
        success?: (boolean|null);

        /** CommandResponse errorCode */
        errorCode?: (string|null);

        /** CommandResponse message */
        message?: (string|null);

        /** CommandResponse deviceInfo */
        deviceInfo?: (lukuid.IDeviceInfoResponse|null);

        /** CommandResponse networkConfig */
        networkConfig?: (lukuid.INetworkConfigResponse|null);

        /** CommandResponse scanRecord */
        scanRecord?: (lukuid.IScanRecord|null);

        /** CommandResponse envRecord */
        envRecord?: (lukuid.IEnvironmentRecord|null);

        /** CommandResponse fetchResponse */
        fetchResponse?: (lukuid.IFetchResponse|null);

        /** CommandResponse fullRecordResponse */
        fullRecordResponse?: (lukuid.IFullRecordResponse|null);

        /** CommandResponse recordBatches */
        recordBatches?: (lukuid.IRecordBatches|null);

        /** CommandResponse heartbeatInit */
        heartbeatInit?: (lukuid.IHeartbeatInitResponse|null);

        /** CommandResponse statusResponse */
        statusResponse?: (lukuid.IStatusResponse|null);

        /** CommandResponse telemetry */
        telemetry?: (lukuid.ITelemetryResponse|null);

        /** CommandResponse certificateResponse */
        certificateResponse?: (lukuid.IGetCertificateResponse|null);

        /** CommandResponse chainResponse */
        chainResponse?: (lukuid.IGetChainResponse|null);

        /** CommandResponse historicalExport */
        historicalExport?: (lukuid.IHistoricalExportResponse|null);

        /** CommandResponse sealArchive */
        sealArchive?: (lukuid.ISealArchiveResponse|null);

        /** CommandResponse signature */
        signature?: (Uint8Array|null);

        /** CommandResponse key */
        key?: (Uint8Array|null);

        /** CommandResponse hasMore */
        hasMore?: (boolean|null);

        /** CommandResponse frameSeq */
        frameSeq?: (number|null);
    }

    /** Represents a CommandResponse. */
    class CommandResponse implements ICommandResponse {

        /**
         * Constructs a new CommandResponse.
         * @param [properties] Properties to set
         */
        constructor(properties?: lukuid.ICommandResponse);

        /** CommandResponse action. */
        public action: string;

        /** CommandResponse requestId. */
        public requestId: string;

        /** CommandResponse status. */
        public status: lukuid.Status;

        /** CommandResponse success. */
        public success: boolean;

        /** CommandResponse errorCode. */
        public errorCode: string;

        /** CommandResponse message. */
        public message: string;

        /** CommandResponse deviceInfo. */
        public deviceInfo?: (lukuid.IDeviceInfoResponse|null);

        /** CommandResponse networkConfig. */
        public networkConfig?: (lukuid.INetworkConfigResponse|null);

        /** CommandResponse scanRecord. */
        public scanRecord?: (lukuid.IScanRecord|null);

        /** CommandResponse envRecord. */
        public envRecord?: (lukuid.IEnvironmentRecord|null);

        /** CommandResponse fetchResponse. */
        public fetchResponse?: (lukuid.IFetchResponse|null);

        /** CommandResponse fullRecordResponse. */
        public fullRecordResponse?: (lukuid.IFullRecordResponse|null);

        /** CommandResponse recordBatches. */
        public recordBatches?: (lukuid.IRecordBatches|null);

        /** CommandResponse heartbeatInit. */
        public heartbeatInit?: (lukuid.IHeartbeatInitResponse|null);

        /** CommandResponse statusResponse. */
        public statusResponse?: (lukuid.IStatusResponse|null);

        /** CommandResponse telemetry. */
        public telemetry?: (lukuid.ITelemetryResponse|null);

        /** CommandResponse certificateResponse. */
        public certificateResponse?: (lukuid.IGetCertificateResponse|null);

        /** CommandResponse chainResponse. */
        public chainResponse?: (lukuid.IGetChainResponse|null);

        /** CommandResponse historicalExport. */
        public historicalExport?: (lukuid.IHistoricalExportResponse|null);

        /** CommandResponse sealArchive. */
        public sealArchive?: (lukuid.ISealArchiveResponse|null);

        /** CommandResponse signature. */
        public signature?: (Uint8Array|null);

        /** CommandResponse key. */
        public key?: (Uint8Array|null);

        /** CommandResponse hasMore. */
        public hasMore?: (boolean|null);

        /** CommandResponse frameSeq. */
        public frameSeq?: (number|null);

        /** CommandResponse payload. */
        public payload?: ("deviceInfo"|"networkConfig"|"scanRecord"|"envRecord"|"fetchResponse"|"fullRecordResponse"|"recordBatches"|"heartbeatInit"|"statusResponse"|"telemetry"|"certificateResponse"|"chainResponse"|"historicalExport"|"sealArchive");

        /**
         * Creates a new CommandResponse instance using the specified properties.
         * @param [properties] Properties to set
         * @returns CommandResponse instance
         */
        public static create(properties?: lukuid.ICommandResponse): lukuid.CommandResponse;

        /**
         * Encodes the specified CommandResponse message. Does not implicitly {@link lukuid.CommandResponse.verify|verify} messages.
         * @param message CommandResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encode(message: lukuid.ICommandResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Encodes the specified CommandResponse message, length delimited. Does not implicitly {@link lukuid.CommandResponse.verify|verify} messages.
         * @param message CommandResponse message or plain object to encode
         * @param [writer] Writer to encode to
         * @returns Writer
         */
        public static encodeDelimited(message: lukuid.ICommandResponse, writer?: $protobuf.Writer): $protobuf.Writer;

        /**
         * Decodes a CommandResponse message from the specified reader or buffer.
         * @param reader Reader or buffer to decode from
         * @param [length] Message length if known beforehand
         * @returns CommandResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decode(reader: ($protobuf.Reader|Uint8Array), length?: number): lukuid.CommandResponse;

        /**
         * Decodes a CommandResponse message from the specified reader or buffer, length delimited.
         * @param reader Reader or buffer to decode from
         * @returns CommandResponse
         * @throws {Error} If the payload is not a reader or valid buffer
         * @throws {$protobuf.util.ProtocolError} If required fields are missing
         */
        public static decodeDelimited(reader: ($protobuf.Reader|Uint8Array)): lukuid.CommandResponse;

        /**
         * Verifies a CommandResponse message.
         * @param message Plain object to verify
         * @returns `null` if valid, otherwise the reason why it is not
         */
        public static verify(message: { [k: string]: any }): (string|null);

        /**
         * Creates a CommandResponse message from a plain object. Also converts values to their respective internal types.
         * @param object Plain object
         * @returns CommandResponse
         */
        public static fromObject(object: { [k: string]: any }): lukuid.CommandResponse;

        /**
         * Creates a plain object from a CommandResponse message. Also converts values to other types if specified.
         * @param message CommandResponse
         * @param [options] Conversion options
         * @returns Plain object
         */
        public static toObject(message: lukuid.CommandResponse, options?: $protobuf.IConversionOptions): { [k: string]: any };

        /**
         * Converts this CommandResponse to JSON.
         * @returns JSON object
         */
        public toJSON(): { [k: string]: any };

        /**
         * Gets the default type url for CommandResponse
         * @param [typeUrlPrefix] your custom typeUrlPrefix(default "type.googleapis.com")
         * @returns The default type url
         */
        public static getTypeUrl(typeUrlPrefix?: string): string;
    }
}
