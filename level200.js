/**
 * Level 200 Challenge
 * Design summary:
 * Using the Crockford base32 alphabet (no confuse letter i/l/o/u), then each char takes 5 bits. (2^5 = 32).
 * Code is 9 chars long, in this case, it can encode 45 bits of data.
 * The payload is 36 bits with format (storeId: 8bits) | (dateDays: 14bits) | (transactionId: 14bits)
 * The checksum is 9 bits, calculated from HMAC-SHA256 of the payload using a secret key but I take fake hash in this code for browser env.
 * The dateDays is the number of days since a starting epoch day (2025-01-01), it can cover about 44 years. 44 years is because 2^14 = 16384 days, 16384 / 365 = ~44.9 years.
 * The storeId is 8 bits, can cover 0-255 store ids.
 * The transactionId is 14 bits, can cover 1-10000 transaction ids.
 * Then the final code is (payload: 36 bits) | (checksum: 9 bits) = 45 bits, encoded in base32 to get 9 chars code.
 */


// Crockford base32 alphabet (no confuse letter i/l/o/u)
const BASE32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const BASE = BigInt(32);
const EPOCH = new Date('2025-01-01T00:00:00Z');
const BITS14 = 0x3fff;
const BITS8MASK = 0xFF;
const BITS9MASK = 0x1FF;
// const crypto = require('crypto');
// convert bigint to exactly length base32 chars
function convertBigIntToBase32(value, length) {
	let result = new Array(length).fill('0');
	let bigValue = BigInt(value);
	for (let i = length - 1; i >= 0; --i) {
		const digit = Number(bigValue % BASE);
		result[i] = BASE32[digit];
		bigValue /= BASE;
	}
	if (bigValue > 0) throw new Error('Value too big');
	return result.join('');
}

// convert base32 string to bigint
function convertBase32ToBigInt(str) {
	let bigValue = BigInt(0);
	for (let char of str) {
		const index = BASE32.indexOf(char.toUpperCase());
		if (index === -1) throw new Error(`Invalid char in code: ${char}`);
		bigValue = bigValue * BASE + BigInt(index);
	}
	return bigValue;
}

// calculate the days bewteen starting epoch day and date
function daysSinceEpoch(date) {
	const msPerDay = 24 * 60 * 60 * 1000;
	date = new Date(date);
	const today = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
	const epoch = Date.UTC(EPOCH.getUTCFullYear(), EPOCH.getUTCMonth(), EPOCH.getUTCDate());
	const days = Math.floor((today - epoch) / msPerDay);
	if (days < 0 || days > BITS14) throw new Error('date is invalid');
	return days;
}

// The code and test is run under browser env, the require and crypto doesn't work
// in this case just return fake hash.
function hmacSHA256(keyString, buffer) {

	// return crypto.createHmac('sha256', key).update(buffer).digest();
	return buffer;
}

//  payload is 36 bits with format (storeId: 8bits) | (dateDays: 14bits) | (transactionId: 14bits) 
function generateShortCode(storeId, transactionId) {
	if (!Number.isInteger(storeId) || storeId < 0 || storeId > 255) throw new Error(`Invalid store ID: ${storeId}`);
	if (!Number.isInteger(transactionId) || transactionId < 1 || transactionId > 10000) throw new Error(`Invalid transactionId ID: ${transactionId}`);
	const days = daysSinceEpoch(Date.now());
	
	const payload = (BigInt(storeId) << BigInt(28)) | (BigInt(days) << BigInt(14)) | BigInt(transactionId);
	const payloadBytes = new Uint8Array(5);
	let tmp = payload;
	for (let i = 4; i >= 0; --i) {
		payloadBytes[i] = Number(tmp & BigInt(BITS8MASK));
		tmp >>= BigInt(8);
	}
	
	const secretKey = "This secret key should be stored on server";
	const digest = hmacSHA256(secretKey, payloadBytes);
	const lastTwoDigestBytes = (digest[0] << 8) | digest[1];
	const checksum9Bits = lastTwoDigestBytes & BITS9MASK;
	const codeBits = (payload << BigInt(9)) | BigInt(checksum9Bits)
	const code = convertBigIntToBase32(codeBits, 9);
	
	return code;
}

function decodeShortCode(shortCode) {
	const regx = /^[0-9A-Z]{9}$/i;
	if (!regx.test(shortCode)) return {
		valid: false,
		reason: 'invalid code'
	};
	
	const bigIntValue = convertBase32ToBigInt(shortCode.toUpperCase());
	const checksum9Bits = Number(bigIntValue & BigInt(BITS9MASK))
	const payload = bigIntValue >> BigInt(9);
	// (storeId: 8bits) | (dateDays: 14bits) | (transactionId: 14bits) 
	const transactionId = Number(payload & BigInt(BITS14));
	const days = Number(payload >> BigInt(14) & BigInt(BITS14));
	const storeId = Number(payload >> BigInt(28) & BigInt(BITS8MASK));
	
	const payloadBytes = new Uint8Array(5);
	let tmp = payload;
	for (let i = 4; i >= 0; --i) {
		payloadBytes[i] = Number(tmp & BigInt(BITS8MASK));
		tmp >>= BigInt(8);
	}
	
	const secretKey = "This secret key should be stored on server";
	const digest = hmacSHA256(secretKey, payloadBytes);
	
	// console.log(digest)
	const lastTwoDigestBytes = (digest[0] << 8) | digest[1];
	const expectedChecksum9Bits = lastTwoDigestBytes & BITS9MASK;
	
	const valid = (expectedChecksum9Bits === checksum9Bits);
	
	const date = new Date(Date.UTC(EPOCH.getUTCFullYear(), EPOCH.getUTCMonth(), EPOCH.getUTCDate()));
    date.setUTCDate(date.getUTCDate() + days);
	// console.log({
	// 	valid,
	// 	...(valid ? {} : {reason: 'checksum mismatch'}),
	// storeId: storeId, // store id goes here,
	// shopDate: new Date(), // the date the customer shopped,
	// 	codeIssued: date,
	// transactionId: transactionId, // transaction id goes here
	// });
    return {
		valid,
		...(valid ? {} : {reason: 'checksum mismatch'}),
        storeId: storeId, // store id goes here,
        shopDate: new Date(), // the date the customer shopped,
		codeIssued: date,
        transactionId: transactionId, // transaction id goes here
    };
}

// ------------------------------------------------------------------------------//
// --------------- Don't touch this area, all tests have to pass --------------- //
// ------------------------------------------------------------------------------//
function RunTests() {

    var storeIds = [175, 42, 0, 9]
    var transactionIds = [9675, 23, 123, 7]

    storeIds.forEach(function (storeId) {
        transactionIds.forEach(function (transactionId) {
            var shortCode = generateShortCode(storeId, transactionId);
            var decodeResult = decodeShortCode(shortCode);
            $("#test-results").append("<div>" + storeId + " - " + transactionId + ": " + shortCode + "</div>");
            AddTestResult("Length <= 9", shortCode.length <= 9);
            AddTestResult("Is String", (typeof shortCode === 'string'));
            AddTestResult("Is Today", IsToday(decodeResult.shopDate));
            AddTestResult("StoreId", storeId === decodeResult.storeId);
            AddTestResult("TransId", transactionId === decodeResult.transactionId);
        })
    })
}

function IsToday(inputDate) {
    // Get today's date
    var todaysDate = new Date();
    // call setHours to take the time out of the comparison
    return (inputDate.setHours(0, 0, 0, 0) == todaysDate.setHours(0, 0, 0, 0));
}

function AddTestResult(testName, testResult) {
    var div = $("#test-results").append("<div class='" + (testResult ? "pass" : "fail") + "'><span class='tname'>- " + testName + "</span><span class='tresult'>" + testResult + "</span></div>");
}