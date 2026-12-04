function decodeClaims(token) {
    const parts = token.split(".");
    if (parts.length !== 3) {
        throw new Error("malformed JWT");
    }
    let payload = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    while (payload.length % 4 !== 0) {
        payload += "=";
    }
    return JSON.parse(Buffer.from(payload, "base64").toString());
}

function decision(r) {
    const authorization = r.headersIn.Authorization || "";
    if (!authorization.startsWith("Bearer ")) {
        return "invalid";
    }
    try {
        const claims = decodeClaims(authorization.slice(7));
        return claims.incident === true ? "blocked" : "allow";
    } catch (e) {
        return "invalid";
    }
}

export default {decision};
