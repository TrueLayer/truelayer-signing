using Xunit;
using System;
using System.Collections.Generic;
using AwesomeAssertions;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Jose;
using Microsoft.Extensions.Primitives;
using static TrueLayer.Signing.Tests.TestData;

namespace TrueLayer.Signing.Tests
{
    public class UsageTest
    {
        public static IEnumerable<object[]> TestCases = new[]
        {
            new TestCase(
                "Shared Test Key",
                Kid,
                PrivateKey,
                PublicKey),
            new TestCase(
                "Length Error Reproduction",
                BugReproduction.LengthError.Kid,
                BugReproduction.LengthError.PrivateKey,
                BugReproduction.LengthError.PublicKey),
        }.Select(x => new object[] { x });

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify(TestCase testCase)
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Sign();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("post") // case-insensitive: no troubles
                .Path(path)
                .Header("X-Whatever-2", "t2345d")
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Verify(tlSignature); // should not throw
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_NoHeaders(TestCase testCase)
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Body(body)
                .Sign();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Body(body)
                .Verify(tlSignature); // should not throw
        }

        // Signing a path with a single trailing slash & trying to verify
        // without that slash should still work. 
        // Verify a path that matches except it has an additional trailing slash
        // should still work too.
        // See #80.
        [Theory]
        [InlineData("/tl-webhook/", "/tl-webhook")]
        [InlineData("/tl-webhook", "/tl-webhook/")]
        public void SignAndVerify_SignedTrailingSlash(string signedPath, string verifyPath)
        {
            var body = "{\"foo\":\"bar\"}";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(signedPath)
                .Body(body)
                .Sign();

            Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(verifyPath)
                .Body(body)
                .Verify(tlSignature);
        }

        // Verify the a static signature used in all lang tests to ensure
        // cross-lang consistency and prevent regression.
        [Fact]
        public void VerifyStaticSignature()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000,\"name\":\"Foo???\"}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";
            var tlSignature = File.ReadAllText(TestResourcePath("tl-signature.txt")).Trim();

            Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .Header("X-Whatever-2", "t2345d")
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Verify(tlSignature); // should not throw
        }

        [Fact]
        public void SignAndVerify_MethodMismatch()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Sign();

            Action verify = () => Verifier.VerifyWithPem(PublicKey)
                .Method("DELETE") // different
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Verify(tlSignature);

            verify.Should().Throw<SignatureException>();
        }

        [Fact]
        public void SignAndVerify_PathMismatch()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Sign();

            Action verify = () => Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path("/merchant_accounts/67b5b1cf-1d0c-45d4-a2ea-61bdc044327c/sweeping") // different
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Verify(tlSignature);

            verify.Should().Throw<SignatureException>();
        }

        [Fact]
        public void SignAndVerify_HeaderMismatch()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Sign();

            Action verify = () => Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", "something-else") // different
                .Body(body)
                .Verify(tlSignature);

            verify.Should().Throw<SignatureException>();
        }

        [Fact]
        public void SignAndVerify_BodyMismatch()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Sign();

            Action verify = () => Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body("{\"currency\":\"GBP\",\"max_amount_in_minor\":5000001}") // different
                .Verify(tlSignature);

            verify.Should().Throw<SignatureException>();
        }

        [Fact]
        public void SignAndVerify_MissingSignatureHeader()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Sign();

            Action verify = () => Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                // missing Idempotency-Key
                .Body(body)
                .Verify(tlSignature);

            verify.Should().Throw<SignatureException>();
        }

        [Fact]
        public void SignAndVerify_RequiredHeaderMissingFromSignature()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Sign();

            Action verify = () => Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .RequireHeader("X-Required") // missing from signature
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Verify(tlSignature);

            verify.Should().Throw<SignatureException>();
        }

        [Fact]
        public void SignAndVerify_RequiredHeaderCaseInsensitivity()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Sign();

            Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .RequireHeader("IdEmPoTeNcY-KeY")
                .Header("iDeMpOtEnCy-kEy", idempotency_key)
                .Body(body)
                .Verify(tlSignature); // should not throw
        }

        [Fact]
        public void SignAndVerify_FlexibleHeaderCaseOrderVerify()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Header("X-Custom", "123")
                .Body(body)
                .Sign();

            Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .Header("X-CUSTOM", "123") // different order & case, it's ok!
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Verify(tlSignature);
        }

        [Fact]
        public void SignAndVerify_StringValuesHeaders()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Header("X-Custom", "123")
                .Body(body)
                .Sign();

            // Simulate ASP.NET Core IHeaderDictionary with StringValues
            var stringValuesHeaders = new Dictionary<string, StringValues>
            {
                ["Idempotency-Key"] = new StringValues(idempotency_key),
                ["X-Custom"] = new StringValues("123"),
                ["X-Empty"] = StringValues.Empty, // should be skipped
                ["X-Null"] = new StringValues(new string?[] { null }), // should be skipped
                ["X-Multiple"] = new StringValues(new[] { "first", "second" }), // only first used
            };

            Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .Headers(stringValuesHeaders)
                .Body(body)
                .Verify(tlSignature); // should not throw
        }

        [Fact]
        public void SignAndVerify_HeaderNameWhitespaceTrimming()
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            // Sign with header names that have leading/trailing whitespace
            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("  Idempotency-Key  ", idempotency_key)
                .Header("\tX-Custom\t", "123")
                .Body(body)
                .Sign();

            // Verify with trimmed header names - should work
            Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Header("X-Custom", "123")
                .Body(body)
                .Verify(tlSignature);

            // Verify the reverse: sign without whitespace, verify with whitespace
            var tlSignature2 = Signer.SignWithPem(Kid, PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Header("X-Custom", "123")
                .Body(body)
                .Sign();

            Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path(path)
                .Header("  Idempotency-Key  ", idempotency_key)
                .Header("\tX-Custom\t", "123")
                .Body(body)
                .Verify(tlSignature2);
        }

        [Fact]
        public void Verifier_ExtractKid()
        {
            var tlSignature = Signer.SignWithPem(Kid, PrivateKey)
                .Method("delete")
                .Path("/foo")
                .Header("X-Custom", "123")
                .Sign();

            Verifier.ExtractKid(tlSignature).Should().Be(Kid);
        }

        [Fact]
        public void VerifierExtractKid_FromInvalidSignature_ShouldThrowSignatureException()
        {
            Action action = () => { Verifier.ExtractKid("an-invalid..signature"); };
            action
                .Should()
                .Throw<SignatureException>()
// exception message changed between version 2.2 and 3.1 due to a migration from Newtonsoft.Json (Json.NET) to System.Text.Json
#if NET11_0_OR_GREATER
                .WithMessage("Failed to parse JWS: The input is not a valid Base-64 string as it contains a non-base 64 character, more than two padding characters, or an illegal character among the padding characters.");
#elif (NETCOREAPP3_1 || NETCOREAPP3_1_OR_GREATER)
                .WithMessage("Failed to parse JWS: 'j' is an invalid start of a value. Path: $ | LineNumber: 0 | BytePositionInLine: 0.");
#else
                .WithMessage("Failed to parse JWS: Unexpected character encountered while parsing value: j. Path '', line 0, position 0.");
#endif
        }

        [Fact]
        public void Verifier_ExtractJku()
        {
            var tlSignature = File.ReadAllText(TestResourcePath("webhook-signature.txt")).Trim();
            Verifier.ExtractJku(tlSignature).Should().Be("https://webhooks.truelayer.com/.well-known/jwks");
        }

        [Fact]
        public void VerifierExtractJku_FromInvalidSignature_ShouldThrowSignatureException()
        {
            Action action = () => { Verifier.ExtractJku("an-invalid..signature"); };
            action
                .Should()
                .Throw<SignatureException>()
// exception message changed between version 2.2 and 3.1 due to a migration from Newtonsoft.Json (Json.NET) to System.Text.Json
#if NET11_0_OR_GREATER
                .WithMessage("Failed to parse JWS: The input is not a valid Base-64 string as it contains a non-base 64 character, more than two padding characters, or an illegal character among the padding characters.");
#elif (NETCOREAPP3_1 || NETCOREAPP3_1_OR_GREATER)
                .WithMessage("Failed to parse JWS: 'j' is an invalid start of a value. Path: $ | LineNumber: 0 | BytePositionInLine: 0.");
#else
                .WithMessage("Failed to parse JWS: Unexpected character encountered while parsing value: j. Path '', line 0, position 0.");
#endif
        }

        [Fact]
        public void Verifier_Jwks()
        {
            var tlSignature = File.ReadAllText(TestResourcePath("webhook-signature.txt")).Trim();
            var jwks = File.ReadAllText(TestResourcePath("jwks.json"));

            Verifier.VerifyWithJwks(jwks)
                .Method("POST")
                .Path("/tl-webhook")
                .Header("x-tl-webhook-timestamp", "2021-11-29T11:42:55Z")
                .Header("content-type", "application/json")
                .Body("{\"event_type\":\"example\",\"event_id\":\"18b2842b-a57b-4887-a0a6-d3c7c36f1020\"}")
                .Verify(tlSignature); // should not throw

            Action verify = () => Verifier.VerifyWithJwks(jwks)
                .Method("POST")
                .Path("/tl-webhook")
                .Header("x-tl-webhook-timestamp", "2021-12-02T14:18:00Z") // different
                .Header("content-type", "application/json")
                .Body("{\"event_type\":\"example\",\"event_id\":\"18b2842b-a57b-4887-a0a6-d3c7c36f1020\"}")
                .Verify(tlSignature);

            verify.Should().Throw<SignatureException>();
        }

        [Fact]
        public void VerifierVerify_InvalidSignature_ShouldThrowSignatureException()
        {
            Action action = () => Verifier.VerifyWithPem(PublicKey)
                .Method("POST")
                .Path("/bar")
                .Body("{}")
                .Verify("an-invalid..signature");

            action
                .Should()
                .Throw<SignatureException>()
// exception message changed between version 2.2 and 3.1 due to a migration from Newtonsoft.Json (Json.NET) to System.Text.Json
#if NET11_0_OR_GREATER
                .WithMessage("Failed to parse JWS: The input is not a valid Base-64 string as it contains a non-base 64 character, more than two padding characters, or an illegal character among the padding characters.");
#elif (NETCOREAPP3_1 || NETCOREAPP3_1_OR_GREATER)
                .WithMessage("Failed to parse JWS: 'j' is an invalid start of a value. Path: $ | LineNumber: 0 | BytePositionInLine: 0.");
#else
                .WithMessage("Failed to parse JWS: Unexpected character encountered while parsing value: j. Path '', line 0, position 0.");
#endif
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public async Task SignAndVerify_AsyncFunction(TestCase testCase)
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            var idempotency_key = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            var path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";

            var signingFunction = SigningFunction.ForPrivateKeyAsync(testCase.PrivateKey);
            
            var tlSignature = await Signer.SignWithFunction(testCase.Kid, signingFunction)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .SignAsync();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("post") // case-insensitive: no troubles
                .Path(path)
                .Header("X-Whatever-2", "t2345d")
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Verify(tlSignature); // should not throw
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void Verify_CustomJoseHeadersSuppliedAsHttpHeaders_NotInPayload(TestCase testCase)
        {
            const string body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            const string idempotencyKey = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            const string path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";
            var headers = new Dictionary<string, string>
            {
                ["Idempotency-Key"] = idempotencyKey,
                ["Tl-Signature-Version"] = "2",
                ["Tl-Signature-Headers"] = "Idempotency-Key",
            };
            
            var signingFunction = SigningFunction.ForPrivateKey(testCase.PrivateKey);

            var joseHeaders = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
            {
                ["alg"] = "ES512",
                ["kid"] = testCase.Kid,
            }));
            var jwsPayload = Base64Url.Encode(Util.BuildV2SigningPayload("POST", path, new List<(string, byte[])>
            {
                ("Idempotency-Key", idempotencyKey.ToUtf8())
            }, body.ToUtf8()));
            var signature = signingFunction($"{joseHeaders}.{jwsPayload}");
            var tlSignature = $"{joseHeaders}..{signature}";

            Action action = () => Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Headers(headers)
                .Body(body)
                .Verify(tlSignature);

            action.Should().Throw<SignatureException>();
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void Verify_CustomJoseHeadersSuppliedAsHttpHeaders_Success(TestCase testCase)
        {
            const string body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":5000000}";
            const string idempotencyKey = "idemp-2076717c-9005-4811-a321-9e0787fa0382";
            const string path = "/merchant_accounts/a61acaef-ee05-4077-92f3-25543a11bd8d/sweeping";
            var headers = new Dictionary<string, string>
            {
                ["Idempotency-Key"] = idempotencyKey,
                ["Tl-Signature-Version"] = "2",
                ["Tl-Signature-Headers"] = "Idempotency-Key,Tl-Signature-Version,Tl-Signature-Headers",
            };
            
            var signingFunction = SigningFunction.ForPrivateKey(testCase.PrivateKey);

            var joseHeaders = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
            {
                ["alg"] = "ES512",
                ["kid"] = testCase.Kid,
            }));
            var jwsPayload = Base64Url.Encode(Util.BuildV2SigningPayload("POST", path,
                headers.Select(x => (x.Key, x.Value.ToUtf8())).ToList(), body.ToUtf8()));
            var signature = signingFunction($"{joseHeaders}.{jwsPayload}");
            var tlSignature = $"{joseHeaders}..{signature}";

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Headers(headers)
                .Body(body)
                .Verify(tlSignature); // should not throw
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_WithJku(TestCase testCase)
        {
            var body = "{\"currency\":\"GBP\",\"max_amount_in_minor\":1}";
            var idempotency_key = $"idemp-{Guid.NewGuid()}";
            var path = "/payments";
            var jku = $"https://{Guid.NewGuid()}.com/.well-known/jwks";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Header("Idempotency-Key", idempotency_key)
                .Body(body)
                .Jku(jku)
                .Sign();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("post")
                .Path(path)
                .Header("X-Extra-1", "qwerty")
                .Header("IDEMPOTENCY-KEY", idempotency_key)
                .Body(body)
                .Verify(tlSignature); // should not throw

            var signatureJku = Verifier.ExtractJku(tlSignature);
            signatureJku.Should().Be(jku);
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_EmptyBody_NotCalled(TestCase testCase)
        {
            // Test when .Body() is not called at all - uses default Array.Empty<byte>()
            var path = "/test/empty-body";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                // .Body() not called - should use default empty byte[]
                .Sign();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                // .Body() not called - should use default empty byte[]
                .Verify(tlSignature); // should not throw
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_EmptyBody_EmptyString(TestCase testCase)
        {
            // Test with empty string body
            var path = "/test/empty-string";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Body("")
                .Sign();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Body("")
                .Verify(tlSignature); // should not throw
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_EmptyBody_ArrayEmpty(TestCase testCase)
        {
            // Test with Array.Empty<byte>()
            var path = "/test/array-empty";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Body(Array.Empty<byte>())
                .Sign();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Body(Array.Empty<byte>())
                .Verify(tlSignature); // should not throw
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_EmptyBody_NewByteArray(TestCase testCase)
        {
            // Test with new byte[0]
            var path = "/test/new-byte-array";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Body(new byte[0])
                .Sign();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Body(new byte[0])
                .Verify(tlSignature); // should not throw
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_EmptyBody_InterchangeableForms(TestCase testCase)
        {
            // All forms of empty body should be interchangeable
            var path = "/test/empty-interchange";

            // Sign with not called
            var sig1 = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Sign();

            // Verify with empty string - should work
            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Body("")
                .Verify(sig1);

            // Sign with empty string
            var sig2 = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Body("")
                .Sign();

            // Verify without calling .Body() - should work
            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Verify(sig2);

            // Sign with Array.Empty<byte>()
            var sig3 = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Body(Array.Empty<byte>())
                .Sign();

            // Verify with new byte[0] - should work
            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Body(new byte[0])
                .Verify(sig3);
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_EmptyBody_Mismatch(TestCase testCase)
        {
            // Empty body vs non-empty body should fail verification
            var path = "/test/empty-mismatch";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("POST")
                .Path(path)
                .Body("") // empty
                .Sign();

            Action verify = () => Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("POST")
                .Path(path)
                .Body("{}") // not empty
                .Verify(tlSignature);

            verify.Should().Throw<SignatureException>();
        }

        [Theory]
        [MemberData(nameof(TestCases))]
        public void SignAndVerify_EmptyBody_WithHeaders(TestCase testCase)
        {
            // Empty body with headers should work
            var path = "/test/empty-with-headers";
            var idempotencyKey = "idemp-empty-body-test";

            var tlSignature = Signer.SignWithPem(testCase.Kid, testCase.PrivateKey)
                .Method("DELETE")
                .Path(path)
                .Header("Idempotency-Key", idempotencyKey)
                .Body(Array.Empty<byte>())
                .Sign();

            Verifier.VerifyWithPem(testCase.PublicKey)
                .Method("DELETE")
                .Path(path)
                .Header("Idempotency-Key", idempotencyKey)
                .Body("")
                .Verify(tlSignature); // should not throw
        }

        public sealed class TestCase
        {
            public TestCase(string name, string kid, string privateKey, string publicKey)
            {
                Name = name;
                Kid = kid;
                PrivateKey = privateKey;
                PublicKey = publicKey;
            }

            private string Name { get; }
            public string Kid { get; }
            public string PrivateKey { get; }
            public string PublicKey { get; }

            public override string ToString() => Name;
        }
    }
}
