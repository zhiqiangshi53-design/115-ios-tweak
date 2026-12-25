// Codex115 - 115 iOS 增强：云下载（自动分批 >100）、迅雷在线字幕搜索/下载、字幕存回网盘当前文件夹
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>
#import <CommonCrypto/CommonDigest.h>
#import <CommonCrypto/CommonHMAC.h>
#import <CommonCrypto/CommonCryptor.h>
#include <string.h>
#include <stdlib.h>

static NSString *const kXunleiAPI = @"https://api-shoulei-ssl.xunlei.com/oracle/subtitle?name=";
static NSString *const kSubUA = @"115Life-SubtitleMatcher/1.0";
static NSString *const kAddUrls = @"https://115.com/web/lixian/?ct=lixian&ac=add_task_urls";
static NSString *const kTaskLists = @"https://115.com/web/lixian/?ct=lixian&ac=task_lists";
static NSString *const kSpace = @"https://115.com/?ct=offline&ac=space";

static __weak UIViewController *gPlayerVC = nil;
static __weak UIWindow *gFabWindow = nil;
static void CodexDiag(NSString *line);
static void CodexEnsureOverlay(void);
static void CodexSubSaveLog(NSString *s);
static void CodexDumpSubtitleClasses(void);
static NSString *CodexCookies115(void);
static id CodexObjIvar(id obj, NSString *name);
static UIWindow *gOverlayWindow;   // v14：供前置声明使用

#pragma mark - helpers

static NSString *CodexEnc(NSString *s) {
    NSCharacterSet *cs = [NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"];
    return [s stringByAddingPercentEncodingWithAllowedCharacters:cs] ?: @"";
}

static NSString *CodexAbbrev(NSString *s, NSUInteger n) {
    if (!s) return @"(null)";
    NSString *t = [s stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
    if (t.length <= n) return t;
    return [[t substringToIndex:n] stringByAppendingString:@"…"];
}

static NSString *CodexTailAbbrev(NSString *s, NSUInteger n) {
    if (!s) return @"(null)";
    if (s.length <= n) return s;
    return [@"…" stringByAppendingString:[s substringFromIndex:s.length - n]];
}

#pragma mark - v15: 115 小文件上传（把字幕直接传进当前网盘文件夹）

static const uint8_t kUpAesKey[16] = {0xfb,0x1a,0x19,0xd6,0x52,0xf5,0xaa,0xf7,0xbc,0x65,0x1d,0x0f,0x69,0xbf,0x42,0x2f};
static const uint8_t kUpAesIv[16]  = {0x69,0xbf,0x42,0x2f,0x49,0x96,0x05,0x50,0xa0,0xad,0x44,0xec,0x34,0x46,0xcb,0x4c};
static const uint8_t kUpPubKey[30] = {0x1d,0x03,0x0e,0x80,0xa1,0x78,0xdc,0xee,0xce,0xcd,0xa3,0x77,0xde,0x12,0x8d,0x8e,0xd9,0xdd,0xcf,0x55,0xae,0x61,0xed,0x46,0xea,0x12,0x1a,0x1c,0xfc,0x81};
static const uint8_t kMd5Salt[20]  = {0x51,0x63,0x6c,0x6d,0x38,0x4d,0x47,0x57,0x55,0x76,0x35,0x39,0x54,0x6e,0x72,0x52,0x30,0x58,0x50,0x67};
static const uint8_t kCrcSalt[21]  = {0x5e,0x6a,0x3e,0x57,0x44,0x33,0x4b,0x72,0x3f,0x4a,0x32,0x67,0x4c,0x46,0x6a,0x44,0x34,0x57,0x32,0x79,0x40};
static NSString *const kUploadUA = @"Mozilla/5.0 115disk/36.2.28 115Browser/36.2.28 115wangpan_android/36.2.28";

static NSString *CodexHexStr(NSData *d, BOOL upper) {
    if (!d.length) return @"";
    const uint8_t *p = (const uint8_t *)d.bytes;
    const char *fmt = upper ? "%02X" : "%02x";
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 2];
    for (NSUInteger i = 0; i < d.length; i++) [s appendFormat:[NSString stringWithUTF8String:fmt], p[i]];
    return s;
}
static NSString *CodexHexLower(NSData *d) { return CodexHexStr(d, NO); }
static NSString *CodexHexUpper(NSData *d) { return CodexHexStr(d, YES); }

static NSData *CodexSHA1Data(NSData *d) {
    unsigned char md[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(d.bytes, (CC_LONG)d.length, md);
    return [NSData dataWithBytes:md length:sizeof(md)];
}
static NSData *CodexMD5Data(NSData *d) {
    unsigned char md[CC_MD5_DIGEST_LENGTH];
    CC_MD5(d.bytes, (CC_LONG)d.length, md);
    return [NSData dataWithBytes:md length:sizeof(md)];
}
static NSString *CodexHMACSHA1B64(NSString *key, NSData *msg) {
    unsigned char hmac[CC_SHA1_DIGEST_LENGTH];
    NSData *kd = [key dataUsingEncoding:NSUTF8StringEncoding];
    CCHmac(kCCHmacAlgSHA1, kd.bytes, (size_t)kd.length, msg.bytes, (size_t)msg.length, hmac);
    return [[NSData dataWithBytes:hmac length:sizeof(hmac)] base64EncodedStringWithOptions:0];
}
static NSData *CodexAES128CBC(NSData *in, BOOL enc) {
    if (!in) return nil;
    // 115 的填充是“对齐则不加填充，否则补 n 个字节的 n”（见 p115cipher._pad/_unpad），不是标准 PKCS7
    NSData *src = in;
    if (enc) {
        NSUInteger pad = 16 - (in.length % 16);
        if (pad < 16) {
            NSMutableData *t = [in mutableCopy];
            uint8_t pb[16];
            memset(pb, (int)pad, (size_t)pad);
            [t appendBytes:pb length:pad];
            src = t;
        }
    } else {
        // v18 关键修复：115 响应密文长度可能不是 16 的倍数（如 156、540 字节），
        // p115cipher 是截断到 len & ~15 再解密，忽略尾部不足一块的字节；不能因此直接判失败
        NSUInteger n = in.length & ~(NSUInteger)15;
        if (!n) return nil;
        if (n != in.length) src = [in subdataWithRange:NSMakeRange(0, n)];
    }
    if (!src.length || (src.length % 16) != 0) return nil;
    NSMutableData *out = [NSMutableData dataWithLength:src.length + kCCBlockSizeAES128];
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(enc ? kCCEncrypt : kCCDecrypt, kCCAlgorithmAES, 0,
                                 kUpAesKey, sizeof(kUpAesKey), kUpAesIv,
                                 src.bytes, src.length, out.mutableBytes, out.length, &moved);
    if (st != kCCSuccess) return nil;
    out.length = moved;
    if (!enc && out.length) {
        const uint8_t *p = (const uint8_t *)out.bytes;
        uint8_t pad = p[out.length - 1];
        if (pad > 0 && pad < 16 && pad <= out.length) {
            BOOL ok = YES;
            for (NSUInteger i = out.length - pad; i < out.length; i++) { if (p[i] != pad) { ok = NO; break; } }
            if (ok) out.length = out.length - pad;
        }
    }
    return out;
}
static NSData *CodexLZ4BlockDecompress(NSData *src) {
    if (!src.length) return nil;
    const uint8_t *s = (const uint8_t *)src.bytes;
    NSUInteger sl = src.length, sp = 0;
    NSMutableData *dest = [NSMutableData dataWithCapacity:sl * 12 + 1024];
    while (sp < sl) {
        uint8_t token = s[sp++];
        NSUInteger lit = token >> 4;
        if (lit == 15) {
            while (sp < sl) { uint8_t b = s[sp++]; lit += b; if (b != 255) break; }
        }
        if (lit) {
            if (sp + lit > sl) lit = sl - sp;
            if (lit) { [dest appendBytes:(s + sp) length:lit]; sp += lit; }
        }
        if (sp >= sl) break;
        if (sp + 2 > sl) break;
        NSUInteger offset = (NSUInteger)s[sp] | ((NSUInteger)s[sp + 1] << 8);
        sp += 2;
        NSUInteger mlen = token & 0x0F;
        if (mlen == 15) {
            while (sp < sl) { uint8_t b = s[sp++]; mlen += b; if (b != 255) break; }
        }
        mlen += 4;
        if (!offset || offset > dest.length) break;
        for (NSUInteger k = 0; k < mlen; k++) {
            const uint8_t *db = (const uint8_t *)dest.bytes;
            uint8_t b = db[dest.length - offset];
            [dest appendBytes:&b length:1];
        }
    }
    return dest;
}
static NSData *CodexDecryptUploadResp(NSData *raw) {
    if (!raw.length) return nil;
    NSData *dec = CodexAES128CBC(raw, NO);
    if (!dec.length) return nil;
    const uint8_t *p = (const uint8_t *)dec.bytes;
    if (p[0] == '{' || p[0] == '[') return dec; // 少数情况直接是明文 JSON
    // v17：115 响应是分块 LZ4：[2 字节小端块长度][LZ4 块]… 每块解压上限 8192
    NSMutableData *out = [NSMutableData data];
    NSUInteger pos = 0, n = dec.length;
    while (pos + 2 <= n) {
        NSUInteger bl = (NSUInteger)p[pos] | ((NSUInteger)p[pos + 1] << 8);
        if (bl == 0 || pos + 2 + bl > n) break;
        NSData *blk = [dec subdataWithRange:NSMakeRange(pos + 2, bl)];
        NSData *d = CodexLZ4BlockDecompress(blk);
        if (!d.length) break;
        [out appendData:d];
        pos += 2 + bl;
    }
    if (out.length) return out;
    NSData *whole = CodexLZ4BlockDecompress(dec);
    return whole.length ? whole : nil;
}
static uint32_t CodexCRC32(NSData *d) {
    uint32_t c = 0xFFFFFFFF;
    const uint8_t *p = (const uint8_t *)d.bytes;
    for (NSUInteger i = 0; i < d.length; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1)));
    }
    return c ^ 0xFFFFFFFF;
}
static NSString *CodexUploadKEC(long long t) {
    uint8_t buf[48];
    int i = 0;
    memcpy(buf, kUpPubKey, 15); i = 15;
    buf[i++] = 0x00; buf[i++] = 0x73; buf[i++] = 0; buf[i++] = 0; buf[i++] = 0;
    buf[i++] = (uint8_t)(t & 0xff); buf[i++] = (uint8_t)((t >> 8) & 0xff);
    buf[i++] = (uint8_t)((t >> 16) & 0xff); buf[i++] = (uint8_t)((t >> 24) & 0xff);
    memcpy(buf + i, kUpPubKey + 15, 15); i += 15;
    buf[i++] = 0x00; buf[i++] = 0x01; buf[i++] = 0; buf[i++] = 0; buf[i++] = 0;
    NSData *head = [NSData dataWithBytes:buf length:(NSUInteger)i];
    NSMutableData *crcIn = [NSMutableData dataWithBytes:kCrcSalt length:sizeof(kCrcSalt)];
    [crcIn appendData:head];
    uint32_t crc = CodexCRC32(crcIn);
    buf[i++] = (uint8_t)(crc & 0xff); buf[i++] = (uint8_t)((crc >> 8) & 0xff);
    buf[i++] = (uint8_t)((crc >> 16) & 0xff); buf[i++] = (uint8_t)((crc >> 24) & 0xff);
    return [[NSData dataWithBytes:buf length:48] base64EncodedStringWithOptions:0];
}
static NSString *CodexPlusEncode(NSString *s) {
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    const uint8_t *p = (const uint8_t *)d.bytes;
    NSMutableString *out = [NSMutableString stringWithCapacity:d.length * 3];
    for (NSUInteger i = 0; i < d.length; i++) {
        uint8_t c = p[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~') {
            [out appendFormat:@"%c", c];
        } else if (c == ' ') {
            [out appendString:@"+"];
        } else {
            [out appendFormat:@"%%%02X", c];
        }
    }
    return out;
}
static NSString *CodexFormEncodeSorted(NSDictionary *d) {
    NSArray *keys = [[d allKeys] sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray *parts = [NSMutableArray array];
    for (NSString *k in keys) {
        id v = d[k];
        if (!v) continue;
        NSString *sv = [v isKindOfClass:NSString.class] ? (NSString *)v : [(NSNumber *)v stringValue];
        if (!sv.length) continue;
        [parts addObject:[NSString stringWithFormat:@"%@=%@", CodexPlusEncode(k), CodexPlusEncode(sv)]];
    }
    return [parts componentsJoinedByString:@"&"];
}
static NSDictionary *CodexUploadBuildPayload(NSString *fileid, NSString *filename, long long fsize,
                                             NSString *cid, NSString *uid, NSString *ukey,
                                             NSString *signKey, NSString *signVal, long long t) {
    NSString *target = [@"U_1_" stringByAppendingString:cid];
    NSString *innerSrc = [NSString stringWithFormat:@"%@%@%@0", uid, fileid, target];
    NSString *inner = CodexHexLower(CodexSHA1Data([innerSrc dataUsingEncoding:NSASCIIStringEncoding]));
    NSMutableData *hd = [NSMutableData dataWithData:[ukey dataUsingEncoding:NSASCIIStringEncoding]];
    [hd appendData:[inner dataUsingEncoding:NSASCIIStringEncoding]];
    [hd appendData:[@"000000" dataUsingEncoding:NSASCIIStringEncoding]];
    NSString *sig = CodexHexUpper(CodexSHA1Data(hd));
    NSString *ts = [NSString stringWithFormat:@"%@%lld%@%@%@%lld", fileid, fsize, signKey ?: @"", signVal ?: @"", uid, t];
    NSMutableData *td = [NSMutableData dataWithBytes:kMd5Salt length:sizeof(kMd5Salt)];
    [td appendData:[ts dataUsingEncoding:NSASCIIStringEncoding]];
    NSString *uidMd5 = CodexHexLower(CodexMD5Data([uid dataUsingEncoding:NSASCIIStringEncoding]));
    [td appendData:[uidMd5 dataUsingEncoding:NSASCIIStringEncoding]];
    [td appendData:[@"36.2.28" dataUsingEncoding:NSASCIIStringEncoding]];
    NSString *tok = CodexHexLower(CodexMD5Data(td));
    NSMutableDictionary *pd = [NSMutableDictionary dictionary];
    pd[@"fileid"] = fileid;
    pd[@"filename"] = filename;
    pd[@"filesize"] = @(fsize).stringValue;
    pd[@"target"] = target;
    pd[@"userid"] = uid;
    pd[@"userkey"] = ukey;
    pd[@"appversion"] = @"36.2.28";
    pd[@"topupload"] = @"true";
    pd[@"t"] = @(t).stringValue;
    pd[@"sig"] = sig;
    pd[@"token"] = tok;
    if (signKey.length) pd[@"sign_key"] = signKey;
    if (signVal.length) pd[@"sign_val"] = signVal;
    NSString *plain = CodexFormEncodeSorted(pd);
    NSData *enc = CodexAES128CBC([plain dataUsingEncoding:NSUTF8StringEncoding], YES);
    return @{@"body": enc ?: [NSData data], @"k_ec": CodexUploadKEC(t)};
}
static NSString *CodexHTTPDate(void) {
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
    df.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"GMT"];
    df.dateFormat = @"EEE, dd MMM yyyy HH:mm:ss 'GMT'";
    return [df stringFromDate:[NSDate date]];
}
static NSString *CodexCookieUID(void) {
    NSString *ck = CodexCookies115();
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"(?:^|;\\s*)UID=([^;]+)" options:0 error:nil];
    NSTextCheckingResult *m = [re firstMatchInString:ck options:0 range:NSMakeRange(0, ck.length)];
    if (m && m.numberOfRanges > 1) return [ck substringWithRange:[m rangeAtIndex:1]];
    return @"";
}
static id CodexFindPlayerService(void) {
    @try {
        NSMutableArray *stack = [NSMutableArray array];
        for (UIWindow *w in UIApplication.sharedApplication.windows) {
            if (w == gOverlayWindow) continue;
            if (w.rootViewController) [stack addObject:w.rootViewController];
        }
        NSMutableSet *seen = [NSMutableSet set];
        while (stack.count) {
            UIViewController *vc = [stack lastObject];
            [stack removeLastObject];
            NSValue *k = [NSValue valueWithPointer:(__bridge void *)vc];
            if ([seen containsObject:k]) continue;
            [seen addObject:k];
            NSString *cn = NSStringFromClass([vc class]);
            if ([cn containsString:@"VideoPlayer"] || [cn containsString:@"VideoPlaying"]) {
                id ps = nil;
                @try { ps = [vc valueForKey:@"playerService"]; } @catch (NSException *e) {}
                if (!ps) ps = CodexObjIvar(vc, @"playerService");
                if (ps) return ps;
            }
            if (vc.presentedViewController) [stack addObject:vc.presentedViewController];
            for (UIViewController *c in vc.childViewControllers) [stack addObject:c];
            if ([vc isKindOfClass:UINavigationController.class]) for (UIViewController *c in ((UINavigationController *)vc).viewControllers) [stack addObject:c];
            if ([vc isKindOfClass:UITabBarController.class]) for (UIViewController *c in ((UITabBarController *)vc).viewControllers) [stack addObject:c];
        }
    } @catch (NSException *e) {}
    return nil;
}
static NSDictionary *CodexCurrentVideoMeta(void) {
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    @try {
        id ps = CodexFindPlayerService();
        if (!ps) {
            UIViewController *vc = gPlayerVC;
            if (!vc) return out;
            @try { ps = [vc valueForKey:@"playerService"]; } @catch (NSException *e) {}
            if (!ps) ps = CodexObjIvar(vc, @"playerService");
        }
        if (!ps) return out;
        @try {
            id fn = [ps valueForKey:@"fileName"];
            if ([fn isKindOfClass:NSString.class] && [fn length]) out[@"fileName"] = fn;
        } @catch (NSException *e) {}
        id mi = nil;
        @try { mi = [ps valueForKey:@"movieItem"]; } @catch (NSException *e) {}
        if (!mi) mi = CodexObjIvar(ps, @"movieItem");
        if (mi) {
            id p = CodexObjIvar(mi, @"pickcode");
            if (!p) { for (NSString *k in @[@"pickCode", @"pickcode", @"pick_code"]) { @try { p = [mi valueForKey:k]; } @catch (NSException *e) {} if (p) break; } }
            if ([p isKindOfClass:NSString.class] && [p length]) out[@"pickcode"] = p;
            else if ([p isKindOfClass:NSNumber.class]) out[@"pickcode"] = [(NSNumber *)p stringValue];
            id fn2 = CodexObjIvar(mi, @"fileName");
            if ([fn2 isKindOfClass:NSString.class] && [fn2 length]) out[@"fileName"] = fn2;
        }
    } @catch (NSException *e) {}
    return out;
}

// v17：取不到内层 MovieItem.pickcode 时，直接用 115 文件列表接口按文件名在 cid 目录里查 pc（pickcode）
// v19：同时返回 fid（数字文件 id，字幕关联 add_caption_map 需要），并返回是否找到
static void CodexFindFileInFolder(NSString *cid, NSString *fileName, void (^done)(NSString *pick, NSString *fid)) {
    if (!cid.length || !fileName.length) { if (done) done(@"", @""); return; }
    NSString *url = [NSString stringWithFormat:@"https://webapi.115.com/files?aid=1&cid=%@&o=file_name&asc=1&show_dir=0&limit=100&offset=0&format=json", CodexEnc(cid)];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    req.timeoutInterval = 20;
    [req setValue:kUploadUA forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"application/json, text/plain, */*" forHTTPHeaderField:@"Accept"];
    NSString *ck = CodexCookies115();
    if (ck.length) [req setValue:ck forHTTPHeaderField:@"Cookie"];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1;
        id jo = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        NSDictionary *root = [jo isKindOfClass:NSDictionary.class] ? jo : @{};
        NSArray *arr = [root[@"data"] isKindOfClass:NSArray.class] ? root[@"data"] : @[];
        NSString *pick = @"", *fid = @"";
        for (id it in arr) {
            if (![it isKindOfClass:NSDictionary.class]) continue;
            id fnObj = it[@"file_name"]; if (![fnObj isKindOfClass:NSString.class]) fnObj = it[@"n"];
            if (![fnObj isKindOfClass:NSString.class]) continue;
            NSString *fnm = (NSString *)fnObj;
            if ([fnm.lowercaseString isEqualToString:fileName.lowercaseString]) {
                id pc = it[@"pc"] ?: it[@"pickcode"] ?: it[@"pick_code"];
                if ([pc isKindOfClass:NSString.class]) pick = (NSString *)pc;
                id fi = it[@"fid"] ?: it[@"file_id"] ?: it[@"fileId"];
                if ([fi isKindOfClass:NSString.class]) fid = (NSString *)fi;
                else if ([fi isKindOfClass:NSNumber.class]) fid = [(NSNumber *)fi stringValue];
                break;
            }
        }
        CodexSubSaveLog([NSString stringWithFormat:@"[file lookup] HTTP %ld state=%@ count=%lu target=%@ pick=%@ fid=%@\n", (long)code, root[@"state"] ?: @"-", (unsigned long)arr.count, CodexAbbrev(fileName, 90), pick.length ? pick : @"-", fid.length ? fid : @"-"]);
        dispatch_async(dispatch_get_main_queue(), ^{ if (done) done(pick, fid); });
    }] resume];
}
// 兼容旧调用
static void CodexFindPickcodeInFolder(NSString *cid, NSString *fileName, void (^done)(NSString *pick)) {
    CodexFindFileInFolder(cid, fileName, ^(NSString *pick, NSString *fid) { if (done) done(pick); });
}

// v18 关键修复：真机实测 115 的 initupload 只要带上登录 Cookie（UID 等）就会返回 402 拒绝，
// 和 p115 一样必须用“不带 Cookie”的会话访问 uplb.115.com；sharedSession 会自动带 Cookie，故单独建无 Cookie 会话
static NSURLSession *CodexNoCookieSession(void) {
    static NSURLSession *sess = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.HTTPShouldSetCookies = NO;
        cfg.HTTPCookieStorage = nil;
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        sess = [NSURLSession sessionWithConfiguration:cfg];
    });
    return sess;
}

@interface Codex115Uploader : NSObject
@property (nonatomic, copy) NSString *cid;
@property (nonatomic, copy) NSString *fileName;
@property (nonatomic, copy) NSString *cloudName;
@property (nonatomic, copy) NSString *uid;
@property (nonatomic, copy) NSString *ukey;
@property (nonatomic, copy) NSString *fileid;
@property (nonatomic, strong) NSData *fileData;
@property (nonatomic, copy) NSString *uploadedFileID;
@property (nonatomic, copy) void (^completion)(BOOL ok, NSString *msg);
@end
@implementation Codex115Uploader

- (NSMutableURLRequest *)reqURL:(NSString *)url method:(NSString *)method withCookie:(BOOL)withCookie {
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    r.HTTPMethod = method;
    r.timeoutInterval = 30;
    [r setValue:kUploadUA forHTTPHeaderField:@"User-Agent"];
    if (withCookie) {
        NSString *ck = CodexCookies115();
        if (ck.length) [r setValue:ck forHTTPHeaderField:@"Cookie"];
    }
    return r;
}
- (NSURLSession *)sessionForCookie:(BOOL)withCookie {
    return withCookie ? [NSURLSession sharedSession] : CodexNoCookieSession();
}

- (void)start { [self fetchUploadInfo]; }

- (void)fetchUploadInfo {
    NSMutableURLRequest *req = [self reqURL:@"https://webapi.115.com/files/uploadinfo?app_id=0" method:@"GET" withCookie:YES];
    [req setValue:@"application/json, text/plain, */*" forHTTPHeaderField:@"Accept"];
    [[[self sessionForCookie:YES] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSString *txt = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
        id jo = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        NSDictionary *root = [jo isKindOfClass:NSDictionary.class] ? jo : @{};
        NSDictionary *dat = [root[@"data"] isKindOfClass:NSDictionary.class] ? root[@"data"] : @{};
        NSDictionary *cu = [root[@"curr_user"] isKindOfClass:NSDictionary.class] ? root[@"curr_user"] : @{};
        id uidRaw = root[@"user_id"] ?: root[@"userid"] ?: dat[@"user_id"] ?: dat[@"userid"] ?: dat[@"uid"] ?: cu[@"user_id"] ?: cu[@"userid"];
        NSString *uid = [uidRaw isKindOfClass:NSString.class] ? (NSString *)uidRaw : ([uidRaw isKindOfClass:NSNumber.class] ? [(NSNumber *)uidRaw stringValue] : nil);
        id ukeyRaw = root[@"userkey"] ?: root[@"user_key"] ?: dat[@"userkey"] ?: dat[@"user_key"] ?: cu[@"userkey"] ?: cu[@"user_key"];
        NSString *ukey = [ukeyRaw isKindOfClass:NSString.class] ? (NSString *)ukeyRaw : nil;
        if (!uid.length) uid = CodexCookieUID();
        CodexSubSaveLog([NSString stringWithFormat:@"[uploadinfo] HTTP %ld uid=%@ ukey=%@ resp=%@\n",
                         (long)([resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1),
                         uid ?: @"-", ukey.length ? @"yes" : @"no", CodexAbbrev(txt, 300)]);
        if (!uid.length || !ukey.length) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.completion(NO, [NSString stringWithFormat:@"取上传凭据失败(HTTP %ld)%@", (long)([resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1), err.localizedDescription ?: @""]);
            });
            return;
        }
        self.uid = uid;
        self.ukey = ukey;
        [self initUploadWithSignKey:@"" signVal:@""];
    }] resume];
}

- (void)initUploadWithSignKey:(NSString *)signKey signVal:(NSString *)signVal {
    long long t = (long long)[[NSDate date] timeIntervalSince1970];
    NSDictionary *p = CodexUploadBuildPayload(self.fileid, self.cloudName, (long long)self.fileData.length,
                                              self.cid, self.uid, self.ukey, signKey ?: @"", signVal ?: @"", t);
    NSString *url = [NSString stringWithFormat:@"https://uplb.115.com/4.0/initupload.php?k_ec=%@", CodexEnc(p[@"k_ec"])];
    NSMutableURLRequest *req = [self reqURL:url method:@"POST" withCookie:NO];
    [req setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = p[@"body"];
    [[[self sessionForCookie:NO] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1;
        NSData *dec = CodexDecryptUploadResp(data);
        NSString *dtxt = dec ? [[NSString alloc] initWithData:dec encoding:NSUTF8StringEncoding] : @"";
        NSString *hd = @"-";
        if (data.length >= 4) {
            const uint8_t *rb = (const uint8_t *)data.bytes;
            hd = [NSString stringWithFormat:@"%02x%02x%02x%02x", rb[0], rb[1], rb[2], rb[3]];
        }
        CodexSubSaveLog([NSString stringWithFormat:@"[initupload] HTTP %ld raw=%lu hd=%@ declen=%lu dec=%@\n", (long)code, (unsigned long)data.length, hd, (unsigned long)dec.length, CodexAbbrev(dtxt, 900)]);
        id jo = dec ? [NSJSONSerialization JSONObjectWithData:dec options:0 error:nil] : nil;
        NSDictionary *r = [jo isKindOfClass:NSDictionary.class] ? jo : nil;
        if (!r) {
            NSString *rawtxt = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
            if (![rawtxt isKindOfClass:NSString.class]) rawtxt = @"";
            dispatch_async(dispatch_get_main_queue(), ^{ self.completion(NO, [NSString stringWithFormat:@"上传初始化失败(HTTP %ld)%@", (long)code, rawtxt.length ? [@" " stringByAppendingString:CodexAbbrev(rawtxt, 80)] : @""]); });
            return;
        }
        NSInteger status = [r[@"status"] respondsToSelector:@selector(integerValue)] ? [r[@"status"] integerValue] : -1;
        if (status == 7) {
            NSString *sk = r[@"sign_key"];
            NSString *check = r[@"sign_check"];
            NSArray *parts = [check isKindOfClass:NSString.class] ? [check componentsSeparatedByString:@"-"] : @[];
            NSMutableString *sv = [NSMutableString string];
            if (parts.count >= 2) {
                long long a = [parts[0] longLongValue], b = [parts[1] longLongValue];
                if (a < 0) a = 0;
                if (b >= (long long)self.fileData.length) b = (long long)self.fileData.length - 1;
                if (b >= a) sv = [CodexHexUpper(CodexSHA1Data([self.fileData subdataWithRange:NSMakeRange((NSUInteger)a, (NSUInteger)(b - a + 1))])) mutableCopy];
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                if (sk.length && sv.length) [self initUploadWithSignKey:sk signVal:sv];
                else self.completion(NO, @"上传二次校验参数异常");
            });
            return;
        }
        if (status == 2) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.completion(YES, [NSString stringWithFormat:@"秒传成功 pickcode=%@", r[@"pickcode"] ?: @""]);
            });
            return;
        }
        if (status == 1) {
            NSDictionary *cb = [r[@"callback"] isKindOfClass:NSDictionary.class] ? r[@"callback"] : nil;
            NSString *object = [r[@"object"] isKindOfClass:NSString.class] ? r[@"object"] : @"";
            NSString *bucket = [r[@"bucket"] isKindOfClass:NSString.class] && [r[@"bucket"] length] ? r[@"bucket"] : @"fhnfile";
            CodexSubSaveLog([NSString stringWithFormat:@"[initupload status1] bucket=%@ object=%@ cbkeys=%@\n", bucket, CodexAbbrev(object, 120), cb ? [[cb allKeys] componentsJoinedByString:@","] : @"-"]);
            if (!object.length || !cb) {
                dispatch_async(dispatch_get_main_queue(), ^{ self.completion(NO, @"上传初始化缺少 object/callback"); });
                return;
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                [self fetchOSSTokenThenUploadObject:object bucket:bucket callback:cb];
            });
            return;
        }
        NSString *sm = r[@"statusmsg"] ?: r[@"message"] ?: @"未知错误";
        dispatch_async(dispatch_get_main_queue(), ^{
            self.completion(NO, [NSString stringWithFormat:@"上传初始化失败 status=%ld %@", (long)status, sm]);
        });
    }] resume];
}

- (void)fetchOSSTokenThenUploadObject:(NSString *)object bucket:(NSString *)bucket callback:(NSDictionary *)cb {
    NSMutableURLRequest *req = [self reqURL:@"https://uplb.115.com/3.0/gettoken.php" method:@"GET" withCookie:NO];
    [[[self sessionForCookie:NO] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        id jo = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        NSDictionary *tk = [jo isKindOfClass:NSDictionary.class] ? jo : nil;
        NSString *akid = tk[@"AccessKeyId"], *aksec = tk[@"AccessKeySecret"], *sectok = tk[@"SecurityToken"];
        if (![akid isKindOfClass:NSString.class] || ![aksec isKindOfClass:NSString.class] || ![sectok isKindOfClass:NSString.class]) {
            CodexSubSaveLog([NSString stringWithFormat:@"[oss token] fail %@\n", CodexAbbrev(data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"", 200)]);
            dispatch_async(dispatch_get_main_queue(), ^{ self.completion(NO, @"取 OSS 上传令牌失败"); });
            return;
        }
        id cb1 = cb[@"callback"], cb2 = cb[@"callback_var"];
        NSString *cbs = [cb1 isKindOfClass:NSString.class] ? cb1 : (cb1 ? [[NSString alloc] initWithData:[NSJSONSerialization dataWithJSONObject:cb1 options:0 error:nil] encoding:NSUTF8StringEncoding] : @"");
        NSString *cbv = [cb2 isKindOfClass:NSString.class] ? cb2 : (cb2 ? [[NSString alloc] initWithData:[NSJSONSerialization dataWithJSONObject:cb2 options:0 error:nil] encoding:NSUTF8StringEncoding] : @"");
        NSString *cbB64 = [[cbs dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0] ?: @"";
        NSString *cbvB64 = [[cbv dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0] ?: @"";
        NSString *date = CodexHTTPDate();
        NSString *ctype = @"application/octet-stream";
        NSMutableString *canon = [NSMutableString stringWithFormat:@"PUT\n\n%@\n%@\n", ctype, date];
        [canon appendFormat:@"x-oss-callback:%@\n", cbB64];
        [canon appendFormat:@"x-oss-callback-var:%@\n", cbvB64];
        [canon appendFormat:@"x-oss-security-token:%@\n", sectok];
        NSString *bk = bucket.length ? bucket : @"fhnfile";
        [canon appendFormat:@"/%@/%@", bk, object];
        NSString *sig = CodexHMACSHA1B64(aksec, [canon dataUsingEncoding:NSUTF8StringEncoding]);
        // v17：object 原样拼到 URL（含 @ 等字符，不做百分号编码），与签名用的资源路径保持一致
        NSString *url = [NSString stringWithFormat:@"https://%@.oss-cn-shenzhen.aliyuncs.com/%@", bk, object];
        NSMutableURLRequest *put = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
        put.HTTPMethod = @"PUT";
        put.timeoutInterval = 40;
        [put setValue:date forHTTPHeaderField:@"Date"];
        [put setValue:ctype forHTTPHeaderField:@"Content-Type"];
        [put setValue:cbB64 forHTTPHeaderField:@"x-oss-callback"];
        [put setValue:cbvB64 forHTTPHeaderField:@"x-oss-callback-var"];
        [put setValue:sectok forHTTPHeaderField:@"x-oss-security-token"];
        [put setValue:[NSString stringWithFormat:@"OSS %@:%@", akid, sig] forHTTPHeaderField:@"Authorization"];
        put.HTTPBody = self.fileData;
        [[CodexNoCookieSession() dataTaskWithRequest:put completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1;
            NSString *txt = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
            CodexSubSaveLog([NSString stringWithFormat:@"[oss put] HTTP %ld err=%@ resp=%@\n", (long)code, err.localizedDescription ?: @"-", CodexAbbrev(txt, 500)]);
            // 解析 115 回调结果，拿字幕文件的 file_id（后续 add_caption_map 关联字幕用）
            NSString *fid = @"";
            if (code >= 200 && code < 300 && data.length) {
                id jo = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                if ([jo isKindOfClass:NSDictionary.class]) {
                    NSDictionary *root = jo;
                    NSDictionary *dat = [root[@"data"] isKindOfClass:NSDictionary.class] ? root[@"data"] : nil;
                    id f = dat[@"file_id"] ?: dat[@"fileId"] ?: dat[@"id"] ?: root[@"file_id"] ?: root[@"fileId"];
                    if ([f isKindOfClass:NSString.class]) fid = f;
                    else if ([f isKindOfClass:NSNumber.class]) fid = [(NSNumber *)f stringValue];
                }
            }
            self.uploadedFileID = fid;
            dispatch_async(dispatch_get_main_queue(), ^{
                if (code >= 200 && code < 300) self.completion(YES, fid.length ? [NSString stringWithFormat:@"上传完成 file_id=%@", fid] : @"上传完成");
                else self.completion(NO, [NSString stringWithFormat:@"上传到 115 失败(HTTP %ld)", (long)code]);
            });
        }] resume];
    }] resume];
}

@end

#pragma mark - runtime introspection (cid / diag)

static NSString *CodexValueDesc(id v) {
    if (!v) return @"nil";
    if ([v isKindOfClass:NSString.class]) {
        NSString *s = (NSString *)v;
        return s.length > 90 ? [[s substringToIndex:90] stringByAppendingString:@"…"] : s;
    }
    if ([v isKindOfClass:NSNumber.class]) return [(NSNumber *)v stringValue];
    return [NSString stringWithFormat:@"<%@>", NSStringFromClass([v class])];
}

static NSString *CodexIvarValue(id obj, Ivar iv) {
    const char *tp = ivar_getTypeEncoding(iv);
    if (!tp) return nil;
    if (tp[0] == '@') {
        return CodexValueDesc(object_getIvar(obj, iv));
    }
    char *base = (char *)(__bridge void *)obj;
    ptrdiff_t off = ivar_getOffset(iv);
    if (!strcmp(tp, @encode(long long))) return [NSString stringWithFormat:@"%lld", *(long long *)(base + off)];
    if (!strcmp(tp, @encode(int))) return [NSString stringWithFormat:@"%d", *(int *)(base + off)];
    if (!strcmp(tp, @encode(long))) return [NSString stringWithFormat:@"%ld", *(long *)(base + off)];
    if (!strcmp(tp, @encode(double))) return [NSString stringWithFormat:@"%.1f", *(double *)(base + off)];
    if (!strcmp(tp, @encode(float))) return [NSString stringWithFormat:@"%.1f", *(float *)(base + off)];
    if (!strcmp(tp, @encode(BOOL))) return [NSString stringWithFormat:@"%d", (int)*(BOOL *)(base + off)];
    if (!strcmp(tp, @encode(short))) return [NSString stringWithFormat:@"%d", (int)*(short *)(base + off)];
    if (!strcmp(tp, @encode(char))) return [NSString stringWithFormat:@"%d", (int)*(char *)(base + off)];
    return nil;
}

static void CodexDumpObj(id obj, NSString *tag, NSMutableString *out) {
    if (!obj) { [out appendFormat:@"%@=nil\n", tag]; return; }
    NSString *cn = NSStringFromClass([obj class]);
    [out appendFormat:@"%@:%@\n", tag, cn];
    @try {
        // 只列 App 自己类的成员变量名（跳过 UI*/NS* 基类的几百个 _xxx 私有成员，避免把诊断撑爆）；不读值防崩
        NSMutableArray *names = [NSMutableArray array];
        Class c = [obj class];
        while (c && c != NSObject.class) {
            NSString *n = NSStringFromClass(c);
            if ([n hasPrefix:@"UI"] || [n hasPrefix:@"NS"] || [n hasPrefix:@"_UI"]) break;
            unsigned int ivn = 0;
            Ivar *ivs = class_copyIvarList(c, &ivn);
            for (unsigned i = 0; i < ivn; i++) {
                const char *nm = ivar_getName(ivs[i]);
                if (!nm) continue;
                NSString *s = [NSString stringWithUTF8String:nm];
                if ([s hasPrefix:@"$__lazy"] ) continue;
                if (names.count < 70) [names addObject:s];
            }
            if (ivs) free(ivs);
            c = class_getSuperclass(c);
        }
        [out appendFormat:@"  ivars: %@\n", [names componentsJoinedByString:@","]];
    } @catch (NSException *e) {}
    // 只用 KVC 安全读候选字段
    NSArray *keys = @[@"fileName", @"filename", @"name", @"cid", @"currentCID", @"catalogID", @"dirID", @"parentID", @"pid",
                      @"fileID", @"fileId", @"pickCode", @"pickcode", @"fileSize", @"sha1", @"title",
                      @"folderID", @"folderId", @"areaID", @"toFolder", @"play_from", @"selectedFileId", @"lableId"];
    for (NSString *k in keys) {
        @try {
            id v = [obj valueForKey:k];
            if ([v isKindOfClass:NSString.class] || [v isKindOfClass:NSNumber.class]) {
                NSString *s = [v isKindOfClass:NSString.class] ? (NSString *)v : [(NSNumber *)v stringValue];
                if (s.length) [out appendFormat:@"  %@=%@\n", k, CodexAbbrev(s, 80)];
            }
        } @catch (NSException *e) {}
    }
    // 直接读 App 自有类的关键值类型/对象成员（Swift 属性不走 KVC，v10 真机确认 FileListBusiness 有 _folderID/_areaID/_toFolder 等）
    for (NSString *ivn in @[@"_folderID", @"_areaID", @"_toFolder", @"_selectedFileId", @"_fileID", @"_cid", @"_parentFolderModel", @"_shareFolderModel"]) {
        Ivar iv = class_getInstanceVariable([obj class], ivn.UTF8String);
        if (!iv) continue;
        @try {
            NSString *v = CodexIvarValue(obj, iv);
            if (v.length) [out appendFormat:@"  ivar %@=%@\n", ivn, CodexAbbrev(v, 90)];
        } @catch (NSException *e) {}
    }
}

static NSString *CodexDigits(id v);

static id CodexObjIvar(id obj, NSString *name) {
    if (!obj) return nil;
    Ivar iv = class_getInstanceVariable([obj class], name.UTF8String);
    if (!iv) return nil;
    const char *tp = ivar_getTypeEncoding(iv);
    if (!tp || tp[0] != '@') return nil;
    @try { return object_getIvar(obj, iv); } @catch (NSException *e) { return nil; }
}

// 直接从成员变量名读 cid（例如 FileListBusiness._folderID 在 Swift 里不是 @objc 属性，KVC 不认）
static NSString *CodexFindCidInIvars(id obj, NSMutableString *why) {
    if (!obj) return nil;
    // 注意：这里故意不含 fileID / id（MovieItem.fileID 是视频文件本身的 id，不是目录 id）
    NSArray<NSString *> *keys = @[@"folderID", @"folderId", @"folder_id", @"cid", @"currentCID", @"currentCid", @"catalogID", @"catalogId",
                                  @"dirID", @"dirId", @"dir_id", @"parentID", @"parentId", @"parent_id", @"pid", @"wp_path_id", @"toFolder", @"areaID", @"fid"];
    for (NSString *k in keys) {
        for (NSString *ivn in @[[@"_" stringByAppendingString:k], k]) {
            Ivar iv = class_getInstanceVariable([obj class], ivn.UTF8String);
            if (!iv) continue;
            @try {
                NSString *v = CodexIvarValue(obj, iv);
                NSString *d = CodexDigits(v);
                if (d) { [why appendFormat:@" %@.ivar.%@=%@", NSStringFromClass([obj class]), ivn, d]; return d; }
            } @catch (NSException *e) {}
        }
    }
    // 再往目录模型里看一层（parentFolderModel / shareFolderModel 里可能有 id/cid/folderID）
    for (NSString *mn in @[@"_parentFolderModel", @"_shareFolderModel", @"_moveFileModel", @"_hiddenFileModel"]) {
        id m = CodexObjIvar(obj, mn);
        if (!m) continue;
        for (NSString *k in keys) {
            for (NSString *ivn in @[[@"_" stringByAppendingString:k], k]) {
                Ivar iv = class_getInstanceVariable([m class], ivn.UTF8String);
                if (!iv) continue;
                @try {
                    NSString *d = CodexDigits(CodexIvarValue(m, iv));
                    if (d) { [why appendFormat:@" %@.%@.%@=%@", NSStringFromClass([obj class]), mn, ivn, d]; return d; }
                } @catch (NSException *e) {}
            }
        }
    }
    return nil;
}

// ---- v12: 播放器对象里 folderID 是 nil 时，沿页面树/目录模型再找 ----
static BOOL CodexHintName(NSString *nm) {
    NSString *l = nm.lowercaseString;
    if ([l containsString:@"share"]) return NO;
    if ([l containsString:@"folder"]) return YES;
    if ([l containsString:@"cid"]) return YES;
    if ([l containsString:@"catalog"]) return YES;
    if ([l containsString:@"dirid"] || [l containsString:@"dir_id"]) return YES;
    if ([l isEqualToString:@"_parentid"] || [l isEqualToString:@"parentid"] || [l isEqualToString:@"_parent_id"]) return YES;
    return NO;
}

static NSString *CodexScanIvarsHint(id obj, NSMutableSet *seen, NSMutableString *why, NSMutableString *tr, int depth) {
    if (!obj || depth > 2) return nil;
    NSValue *key = [NSValue valueWithPointer:(__bridge void *)obj];
    if ([seen containsObject:key]) return nil;
    [seen addObject:key];
    if (depth == 0) {
        NSString *exact = CodexFindCidInIvars(obj, why);
        if (exact) return exact;
    }
    Class c = [obj class];
    NSMutableArray *childObjs = [NSMutableArray array];
    while (c && c != NSObject.class) {
        NSString *cn = NSStringFromClass(c);
        if ([cn hasPrefix:@"UI"] || [cn hasPrefix:@"NS"] || [cn hasPrefix:@"_UI"] || [cn hasPrefix:@"CA"] || [cn hasPrefix:@"MK"] || [cn hasPrefix:@"Swift"]) break;
        unsigned n = 0;
        Ivar *ivs = class_copyIvarList(c, &n);
        NSString *hit = nil;
        for (unsigned i = 0; i < n && !hit; i++) {
            const char *nm = ivar_getName(ivs[i]);
            if (!nm) continue;
            NSString *s = [NSString stringWithUTF8String:nm];
            if ([s hasPrefix:@"$__lazy"]) continue;
            const char *tp = ivar_getTypeEncoding(ivs[i]);
            BOOL isObj = (tp && tp[0] == '@');
            @try {
                if (CodexHintName(s)) {
                    NSString *v = CodexIvarValue(obj, ivs[i]);
                    if (tr && tr.length < 4000) [tr appendFormat:@"hint %@.%@=%@\n", NSStringFromClass([obj class]), s, CodexAbbrev(v ?: @"(nil)", 60)];
                    NSString *d = CodexDigits(v);
                    if (d) { if (why) [why appendFormat:@" %@.%@=%@", NSStringFromClass([obj class]), s, d]; hit = d; break; }
                } else if (isObj && depth < 2) {
                    id child = object_getIvar(obj, ivs[i]);
                    if (child) {
                        NSString *ccn = NSStringFromClass([child class]);
                        if ([ccn containsString:@"Folder"] || [ccn containsString:@"FileList"] || [ccn containsString:@"Business"] || [ccn containsString:@"Model"] || [ccn containsString:@"Data"] || [ccn containsString:@"Catalog"]) [childObjs addObject:child];
                    }
                }
            } @catch (NSException *e) {}
        }
        if (ivs) free(ivs);
        if (hit) return hit;
        c = class_getSuperclass(c);
    }
    for (id ch in childObjs) {
        NSString *d = CodexScanIvarsHint(ch, seen, why, tr, depth + 1);
        if (d) return d;
    }
    return nil;
}

static NSString *CodexScanVCTree(UIViewController *vc, NSMutableSet *seen, NSMutableString *why, NSMutableString *tr, int depth) {
    if (!vc || depth > 12) return nil;
    NSValue *key = [NSValue valueWithPointer:(__bridge void *)vc];
    if ([seen containsObject:key]) return nil;
    [seen addObject:key];
    NSString *cn = NSStringFromClass([vc class]);
    if (tr && tr.length < 4000) [tr appendFormat:@"vcTree %@\n", cn];
    // v13：注意用独立的 seen（vetree 用的 seen 里已经放了 vc 自己，复用会被直接判重跳过 → v12 扫描什么都没扫出来）
    NSString *d = CodexScanIvarsHint(vc, [NSMutableSet set], why, tr, 0);
    if (d) { if (why) [why appendFormat:@" @%@", cn]; return d; }
    if ([vc isKindOfClass:UITabBarController.class]) {
        d = CodexScanVCTree(((UITabBarController *)vc).selectedViewController, seen, why, tr, depth + 1);
        if (d) return d;
    }
    if ([vc isKindOfClass:UINavigationController.class]) {
        for (UIViewController *c in ((UINavigationController *)vc).viewControllers) {
            d = CodexScanVCTree(c, seen, why, tr, depth + 1);
            if (d) return d;
        }
    }
    for (UIViewController *c in vc.childViewControllers) {
        d = CodexScanVCTree(c, seen, why, tr, depth + 1);
        if (d) return d;
    }
    if (vc.presentedViewController) {
        d = CodexScanVCTree(vc.presentedViewController, seen, why, tr, depth + 1);
        if (d) return d;
    }
    return nil;
}

static NSString *CodexScanWindowsForCid(NSMutableString *why, NSMutableString *tr) {
    @try {
        NSMutableSet *seen = [NSMutableSet set];
        for (UIWindow *w in UIApplication.sharedApplication.windows) {
            NSString *wcn = NSStringFromClass(w.class);
            if ([wcn containsString:@"Keyboard"] || [wcn containsString:@"TextEffects"] || [wcn containsString:@"Input"]) continue;
            if (!w.rootViewController) continue;
            NSString *d = CodexScanVCTree(w.rootViewController, seen, why, tr, 0);
            if (d) return d;
        }
    } @catch (NSException *e) {}
    return nil;
}

static NSArray *CodexPlayerObjects(void) {
    NSMutableArray *arr = [NSMutableArray array];
    UIViewController *vc = gPlayerVC;
    if (!vc) return arr;
    [arr addObject:vc];
    id ps = nil;
    @try { ps = [vc valueForKey:@"playerService"]; } @catch (NSException *e) {}
    if (ps) {
        [arr addObject:ps];
        @try { id mi = [ps valueForKey:@"movieItem"]; if (mi) [arr addObject:mi]; } @catch (NSException *e) {}
        id ss = CodexObjIvar(ps, @"subtitleService");   // v14：115 自带字幕服务对象，查它怎么挂字幕
        if (ss) [arr addObject:ss];
    }
    id fl = nil;
    @try { fl = [vc valueForKey:@"fileListBusiness"]; } @catch (NSException *e) {}
    if (fl) {
        [arr addObject:fl];
        // 当前目录模型挂在 fileListBusiness._parentFolderModel / _shareFolderModel 上（Swift 属性，KVC 可能取不到，改读 ivar）
        for (NSString *k in @[@"parentFolderModel", @"shareFolderModel", @"moveFileModel", @"hiddenFileModel"]) {
            id m = nil;
            @try { m = [fl valueForKey:k]; } @catch (NSException *e) {}
            if (!m) m = CodexObjIvar(fl, [@"_" stringByAppendingString:k]);
            if (m && ![arr containsObject:m]) [arr addObject:m];
        }
    }
    // v12：打开播放器的上一页（网盘文件列表页）很可能才持有当前目录 id
    id fvc = CodexObjIvar(vc, @"fromVC");
    if (!fvc) { @try { fvc = [vc valueForKey:@"fromVC"]; } @catch (NSException *e) {} }
    if (fvc && [fvc isKindOfClass:UIViewController.class] && ![arr containsObject:fvc]) {
        [arr addObject:fvc];
        // 文件列表页自己的 fileListBusiness（里面 _folderID 才可能是有值的那个）
        id fl2 = CodexObjIvar(fvc, @"fileListBusiness");
        if (!fl2) { @try { fl2 = [fvc valueForKey:@"fileListBusiness"]; } @catch (NSException *e) {} }
        if (fl2 && ![arr containsObject:fl2]) [arr addObject:fl2];
    }
    return arr;
}

static NSArray<NSString *> *CodexCidKeys(void) {
    return @[@"folderID", @"folderId", @"folder_id", @"cid", @"currentCID", @"currentCid", @"catalogID", @"catalogId",
             @"dirID", @"dirId", @"dir_id", @"parentID", @"parentId", @"parent_id", @"pid", @"wp_path_id", @"toFolder",
             @"fileID", @"fileId", @"id", @"areaID"];
}

static NSString *CodexDigits(id v) {
    NSString *s = nil;
    if ([v isKindOfClass:NSString.class]) s = (NSString *)v;
    else if ([v isKindOfClass:NSNumber.class]) s = [(NSNumber *)v stringValue];
    if (s.length < 5) return nil;
    NSCharacterSet *nonDigits = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
    if ([s rangeOfCharacterFromSet:nonDigits].location != NSNotFound) return nil;
    if ([s longLongValue] <= 0) return nil;
    return s;
}

static NSString *CodexFindCidIn(id obj, NSMutableString *why) {
    if (!obj) return nil;
    for (NSString *k in CodexCidKeys()) {
        @try {
            id v = [obj valueForKey:k];
            NSString *d = CodexDigits(v);
            if (d) { [why appendFormat:@" %@.%@=%@", NSStringFromClass([obj class]), k, d]; return d; }
        } @catch (NSException *e) {}
    }
    // KVC 不认的 Swift 属性：直接用 getter（只调返回对象类型的）
    for (NSString *k in CodexCidKeys()) {
        SEL sel = NSSelectorFromString(k);
        if (![obj respondsToSelector:sel]) continue;
        Method mm = class_getInstanceMethod([obj class], sel);
        if (!mm) continue;
        char *rt = method_copyReturnType(mm);
        BOOL isObj = (rt && rt[0] == '@');
        if (rt) free(rt);
        if (!isObj) continue;
        @try {
            IMP imp = [obj methodForSelector:sel];
            id v = ((id (*)(id, SEL))imp)(obj, sel);
            NSString *d = CodexDigits(v);
            if (d) { [why appendFormat:@" %@.getter.%@=%@", NSStringFromClass([obj class]), k, d]; return d; }
        } @catch (NSException *e) {}
    }
    return CodexFindCidInIvars(obj, why);
}

static NSString *gDetectedCid = nil;
static NSString *gCidWhy = nil;
static NSString *gSeenPlayerClass = nil;
static NSString *gSeenAnyVC = nil;
static NSMutableString *gPlayerDump = nil;

static NSString *CodexCurrentCid(NSMutableString *why) {
    NSString *manualRaw = [[NSUserDefaults standardUserDefaults] stringForKey:@"codex_manual_cid"];
    NSString *manual = CodexDigits(manualRaw);
    if (manualRaw.length && !manual) { // 存进去的不是纯数字（比如误粘了文件路径）→ 自动清掉，别当 cid 用
        [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"codex_manual_cid"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
    if (manual.length) { if (why) [why appendString:@" manual"]; return manual; }
    if (gDetectedCid.length) { if (why && gCidWhy.length) [why appendString:gCidWhy]; return gDetectedCid; }
    for (id o in CodexPlayerObjects()) {
        NSString *d = CodexFindCidIn(o, why);
        if (d) { gDetectedCid = d; return d; }
    }
    NSString *d2 = CodexScanWindowsForCid(why, nil);
    if (d2) { gDetectedCid = d2; return d2; }
    return nil;
}

// 播放页一出现就调用：当场探测 cid + 抓一份字段转储落盘（不依赖之后 gPlayerVC 还活着）
static void CodexDetectOnPlayer(UIViewController *vc) {
    @try {
        gSeenPlayerClass = NSStringFromClass([vc class]);
        UIViewController *oldPVC = gPlayerVC;
        gPlayerVC = vc;
        NSArray *objs = CodexPlayerObjects();       // vc + playerService + movieItem + fileListBusiness
        if (objs.count <= 1) { gPlayerVC = oldPVC; return; }   // 只有 vc 自己（如 VideoPlayingViewController 子页面），不覆盖真正的播放器
        BOOL same = (gPlayerDump.length > 0 && gDetectedCid.length > 0 && [gPlayerDump hasPrefix:[NSString stringWithFormat:@"vc=%@", gSeenPlayerClass]]);
        if (same) return;
        gDetectedCid = nil; gCidWhy = nil; gPlayerDump = nil;
        NSMutableString *why = [NSMutableString string];
        NSString *c = nil;
        for (id o in objs) {
            c = CodexFindCidIn(o, why);
            if (c) break;
        }
        NSMutableString *treeTr = [NSMutableString string];
        if (!c) c = CodexScanWindowsForCid(why, treeTr);   // v12：播放器对象里没有就扫页面栈
        if (c) gDetectedCid = c;
        gCidWhy = [why copy] ?: @"";
        gPlayerDump = [NSMutableString string];
        [gPlayerDump appendFormat:@"vc=%@\n", gSeenPlayerClass];
        for (id o in objs) {
            CodexDumpObj(o, [NSString stringWithFormat:@"obj.%@", NSStringFromClass([o class])], gPlayerDump);
        }
        if (treeTr.length) [gPlayerDump appendFormat:@"--scan--\n%@", treeTr];
        [gPlayerDump appendFormat:@"cid=%@ why=%@\n", c ?: @"(nil)", why];
        NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_player_dump.txt"];
        [gPlayerDump writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CodexDumpSubtitleClasses();   // v14：字幕相关类的完整方法清单落盘
    } @catch (NSException *e) {
        CodexDiag([NSString stringWithFormat:@"EXC detect: %@ %@", e.name, e.reason]);
    }
}

static NSString *CodexPlayerDiag(void) {
    NSMutableString *s = [NSMutableString string];
    [s appendFormat:@"gPlayerVC=%@ seenPlayer=%@ lastVC=%@\n", gPlayerVC ? NSStringFromClass([gPlayerVC class]) : @"nil", gSeenPlayerClass ?: @"(未匹配播放页)", gSeenAnyVC ?: @"?"];
    if (gPlayerDump.length) {
        NSString *d = gPlayerDump.length > 6500 ? [gPlayerDump substringToIndex:6500] : gPlayerDump;
        [s appendFormat:@"dump:\n%@\n", d];
    } else {
        for (id o in CodexPlayerObjects()) CodexDumpObj(o, [NSString stringWithFormat:@"obj.%@", NSStringFromClass([o class])], s);
    }
    NSMutableString *why = [NSMutableString string];
    NSString *cid = CodexCurrentCid(why);
    [s appendFormat:@"CID=%@ why=%@\n", cid ?: @"(未识别)", why.length ? why : (gCidWhy ?: @"")];
    return s;
}

static NSString *CodexCookies115(void) {
    NSMutableArray *pairs = [NSMutableArray array];
    NSHTTPCookieStorage *st = [NSHTTPCookieStorage sharedHTTPCookieStorage];
    for (NSHTTPCookie *c in st.cookies) {
        NSString *d = c.domain.lowercaseString;
        if ([d containsString:@"115.com"] || [d containsString:@"115cdn"] || [d containsString:@"anysdk"]) {
            [pairs addObject:[NSString stringWithFormat:@"%@=%@", c.name, c.value]];
        }
    }
    return [pairs componentsJoinedByString:@"; "];
}

static NSString *CodexStripExt(NSString *name) {
    if (!name.length) return @"";
    NSString *base = [name lastPathComponent];
    NSRange r = [base rangeOfString:@"." options:NSBackwardsSearch];
    if (r.location != NSNotFound && r.location > 0) base = [base substringToIndex:r.location];
    return base;
}

static NSString *CodexSafeFileName(NSString *s) {
    NSMutableString *m = [NSMutableString string];
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (c == '/' || c == '\\' || c == ':' || c < 32) [m appendString:@"_"];
        else [m appendFormat:@"%C", c];
    }
    if (!m.length) [m appendString:@"subtitle"];
    if (m.length > 80) m = [[m substringToIndex:80] mutableCopy];
    return m;
}

static void CodexToast(UIView *host, NSString *msg) {
    UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(16, host.bounds.size.height - 120, host.bounds.size.width - 32, 44)];
    l.backgroundColor = [UIColor colorWithWhite:0 alpha:0.82];
    l.textColor = UIColor.whiteColor;
    l.font = [UIFont systemFontOfSize:14];
    l.textAlignment = NSTextAlignmentCenter;
    l.numberOfLines = 2;
    l.layer.cornerRadius = 8;
    l.clipsToBounds = YES;
    l.text = msg;
    [host addSubview:l];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [l removeFromSuperview];
    });
}

static NSArray<NSString *> *CodexExtractLinks(NSString *text) {
    NSMutableArray *out = [NSMutableArray array];
    if (!text.length) return out;
    NSString *pattern = @"(magnet:\\?xt=[^\\s\"'<>\\u3000]+)|(ed2k://[^\\s\"'<>\\u3000]+)|(thunder://[^\\s\"'<>\\u3000]+)|(ftp://[^\\s\"'<>\\u3000]+)|(https?://[^\\s\"'<>\\u3000]+)|(115://[^\\s\"'<>\\u3000]+)";
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:pattern options:NSRegularExpressionCaseInsensitive error:nil];
    [re enumerateMatchesInString:text options:0 range:NSMakeRange(0, text.length) usingBlock:^(NSTextCheckingResult *m, NSMatchingFlags flags, BOOL *stop) {
        if (!m) return;
        NSString *s = [text substringWithRange:m.range];
        NSString *trim = @",.;:)]}）】，。；、";
        while (s.length && [trim rangeOfString:[s substringFromIndex:s.length - 1]].location != NSNotFound) {
            s = [s substringToIndex:s.length - 1];
        }
        if (s.length > 6) [out addObject:s];
    }];
    return out;
}

static void CodexSwz(Class cls, SEL orig, SEL alt) {
    Method m1 = class_getInstanceMethod(cls, orig);
    Method m2 = class_getInstanceMethod(cls, alt);
    if (m1 && m2) method_exchangeImplementations(m1, m2);
}

#pragma mark - Cloud download VC

@interface CodexCloudVC : UIViewController
@property (nonatomic, strong) UITextView *input;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UILabel *status;
@property (nonatomic, assign) BOOL busy;
@end

@implementation CodexCloudVC

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"云下载（自动分批）";
    self.view.backgroundColor = [UIColor colorWithWhite:0.96 alpha:1];
    self.navigationItem.rightBarButtonItems = @[
        [[UIBarButtonItem alloc] initWithTitle:@"复制" style:UIBarButtonItemStylePlain target:self action:@selector(onCopyLog)],
        [[UIBarButtonItem alloc] initWithTitle:@"诊断" style:UIBarButtonItemStylePlain target:self action:@selector(onDiag)]
    ];

    UIButton *paste = [UIButton buttonWithType:UIButtonTypeSystem];
    [paste setTitle:@"粘贴剪贴板" forState:UIControlStateNormal];
    paste.backgroundColor = [UIColor colorWithWhite:0.86 alpha:1];
    paste.layer.cornerRadius = 6;
    [paste setTitleColor:UIColor.blackColor forState:UIControlStateNormal];
    paste.tag = 101;
    [paste addTarget:self action:@selector(onPaste) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:paste];

    self.input = [[UITextView alloc] init];
    self.input.font = [UIFont systemFontOfSize:14];
    self.input.layer.borderColor = [UIColor colorWithWhite:0.8 alpha:1].CGColor;
    self.input.layer.borderWidth = 1;
    self.input.layer.cornerRadius = 6;
    self.input.text = @"";
    [self.view addSubview:self.input];

    UIButton *submit = [UIButton buttonWithType:UIButtonTypeSystem];
    [submit setTitle:@"开始云下载" forState:UIControlStateNormal];
    submit.backgroundColor = [UIColor colorWithRed:0.12 green:0.55 blue:0.95 alpha:1];
    [submit setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    submit.titleLabel.font = [UIFont boldSystemFontOfSize:17];
    submit.layer.cornerRadius = 8;
    submit.tag = 102;
    [submit addTarget:self action:@selector(onSubmit) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:submit];

    self.status = [[UILabel alloc] init];
    self.status.font = [UIFont systemFontOfSize:14];
    self.status.numberOfLines = 0;
    self.status.text = @"粘贴 magnet / ed2k / http(s) / ftp / thunder 链接（支持一次粘贴很多条，>100 条自动分批提交）。";
    [self.view addSubview:self.status];

    self.logView = [[UITextView alloc] init];
    self.logView.font = [UIFont fontWithName:@"Menlo" size:11] ?: [UIFont systemFontOfSize:11];
    self.logView.editable = NO;
    self.logView.layer.borderColor = [UIColor colorWithWhite:0.8 alpha:1].CGColor;
    self.logView.layer.borderWidth = 1;
    self.logView.layer.cornerRadius = 6;
    self.logView.backgroundColor = [UIColor colorWithWhite:0.985 alpha:1];
    [self.view addSubview:self.logView];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width, h = self.view.bounds.size.height;
    CGFloat top = self.view.safeAreaInsets.top + 8, bottom = self.view.safeAreaInsets.bottom;
    CGFloat y = top;
    UIButton *paste = [self.view viewWithTag:101];
    paste.frame = CGRectMake(12, y, (w - 36) / 2, 36);
    UIButton *submit = [self.view viewWithTag:102];
    submit.frame = CGRectMake(12 + (w - 36) / 2 + 12, y, (w - 36) / 2, 36);
    y += 44;
    CGFloat inputH = (h - top - bottom - 44 - 44 - 70 - 24) * 0.42;
    self.input.frame = CGRectMake(12, y, w - 24, inputH);
    y += inputH + 8;
    self.status.frame = CGRectMake(12, y, w - 24, 60);
    y += 64;
    self.logView.frame = CGRectMake(12, y, w - 24, MAX(60, h - bottom - y - 8));
}

- (void)onPaste {
    NSString *s = UIPasteboard.generalPasteboard.string;
    if (s.length) {
        self.input.text = s;
        NSArray *links = CodexExtractLinks(s);
        self.status.text = [NSString stringWithFormat:@"已粘贴，识别到 %lu 条链接。", (unsigned long)links.count];
    } else {
        CodexToast(self.view, @"剪贴板是空的");
    }
}

- (void)appendLog:(NSString *)s {
    self.logView.text = [self.logView.text stringByAppendingString:[s stringByAppendingString:@"\n"]];
    NSRange r = NSMakeRange(self.logView.text.length, 0);
    [self.logView scrollRangeToVisible:r];
}

// returns @[ok, fail]
static NSArray<NSNumber *> *CodexParseAddResponse(NSString *resp) {
    if (!resp.length) return @[@0, @0];
    NSString *t = [resp stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (![t hasPrefix:@"{"]) {
        NSRange r = [t rangeOfString:@"{"];
        if (r.location != NSNotFound) t = [t substringFromIndex:r.location];
    }
    NSData *d = [t dataUsingEncoding:NSUTF8StringEncoding];
    id obj = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
    if (![obj isKindOfClass:NSDictionary.class]) return @[@0, @1];
    NSDictionary *jo = obj;
    NSInteger errNo = [jo[@"errno"] respondsToSelector:@selector(integerValue)] ? [jo[@"errno"] integerValue] : ([jo[@"errcode"] respondsToSelector:@selector(integerValue)] ? [jo[@"errcode"] integerValue] : 0);
    BOOL state = [jo[@"state"] respondsToSelector:@selector(boolValue)] ? [jo[@"state"] boolValue] : NO;
    id arr = jo[@"result"];
    if ([arr isKindOfClass:NSArray.class] && [arr count] > 0) {
        NSInteger ok = 0, fail = 0;
        for (id it in (NSArray *)arr) {
            if ([it isKindOfClass:NSDictionary.class]) {
                NSDictionary *o = it;
                NSInteger e2 = o[@"errno"] ? [o[@"errno"] integerValue] : (o[@"errcode"] ? [o[@"errcode"] integerValue] : 0);
                BOOL st = o[@"state"] ? [o[@"state"] boolValue] : NO;
                if (st || e2 == 10008) ok++; else fail++;
            } else {
                if (state) ok++; else fail++;
            }
        }
        if (ok == 0 && fail == 0) { if (state) ok = arr ? [arr count] : 1; else fail = arr ? [arr count] : 1; }
        return @[@(ok), @(fail)];
    }
    if (errNo == 10008 || state) return @[@1, @0];
    return @[@0, @1];
}

- (void)onSubmit {
    if (self.busy) { CodexToast(self.view, @"上一次提交还在进行中…"); return; }
    NSArray *links = CodexExtractLinks(self.input.text ?: @"");
    if (!links.count) {
        self.status.text = @"没有识别到链接（支持 magnet / ed2k / http(s) / ftp / thunder）";
        return;
    }
    NSMutableOrderedSet *set = [NSMutableOrderedSet orderedSet];
    for (NSString *s in links) [set addObject:s];
    NSArray *uniq = set.array;
    const NSInteger BATCH = 100; // 服务端单次上限
    NSInteger total = uniq.count;
    NSInteger batches = (total + BATCH - 1) / BATCH;
    self.busy = YES;
    self.logView.text = @"";
    [self appendLog:[NSString stringWithFormat:@"共识别 %ld 条链接，分 %ld 批提交（每批最多 %ld 条）", (long)total, (long)batches, (long)BATCH]];
    self.status.text = [NSString stringWithFormat:@"开始提交 %ld 条…", (long)total];

    __block NSInteger pos = 0, bi = 0, okAll = 0, failAll = 0;

    // recursive block
    __block void (^nextBatch)(void);
    nextBatch = ^{
        if (pos >= total) {
            self.busy = NO;
            NSString *sum = [NSString stringWithFormat:@"分批提交完成：成功 %ld 条，失败/未新建 %ld 条（共 %ld 条，分 %ld 批）", (long)okAll, (long)failAll, (long)total, (long)bi];
            [self appendLog:sum];
            self.status.text = sum;
            return;
        }
        bi++;
        NSInteger remaining = total - pos;
        NSInteger take = MIN(BATCH, remaining);
        if (remaining > BATCH && remaining - BATCH == 1) take = BATCH - 1; // 避免最后只剩 1 条
        NSMutableString *body = [NSMutableString string];
        for (NSInteger i = 0; i < take; i++) {
            [body appendFormat:@"url[%ld]=%@&", (long)i, CodexEnc(uniq[pos + i])];
        }
        pos += take;
        NSInteger curBi = bi;
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:kAddUrls]];
        req.HTTPMethod = @"POST";
        req.timeoutInterval = 30;
        [req setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
        [req setValue:@"application/json, text/plain, */*" forHTTPHeaderField:@"Accept"];
        [req setValue:@"XMLHttpRequest" forHTTPHeaderField:@"X-Requested-With"];
        req.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];
        NSString *ck = CodexCookies115();
        if (ck.length) [req setValue:ck forHTTPHeaderField:@"Cookie"];
        NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            NSString *resp = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
            NSInteger code = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : -1;
            NSArray<NSNumber *> *r = CodexParseAddResponse(resp);
            dispatch_async(dispatch_get_main_queue(), ^{
                okAll += r[0].integerValue;
                failAll += r[1].integerValue;
                NSString *line = [NSString stringWithFormat:@"第 %ld/%ld 批（%ld 条）HTTP %ld：成功 %@，失败 %@  %@", (long)curBi, (long)batches, (long)take, (long)code, r[0], r[1], CodexAbbrev(resp, 200)];
                if (error) line = [line stringByAppendingFormat:@" [ERR %@]", error.localizedDescription];
                [self appendLog:line];
                self.status.text = [NSString stringWithFormat:@"进行中：第 %ld/%ld 批完成，累计成功 %ld 条…", (long)curBi, (long)batches, (long)okAll];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.7 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    nextBatch();
                });
            });
        }];
        [task resume];
    };
    nextBatch();
}

- (void)onCopyLog {
    NSString *t = self.logView.text.length ? self.logView.text : @"";
    if (!t.length) { CodexToast(self.view, @"还没有内容，先点「诊断」"); return; }
    UIPasteboard.generalPasteboard.string = t;
    CodexToast(self.view, @"已复制到剪贴板，可直接粘贴发送");
}

- (void)onDiag {
    NSMutableString *s = [NSMutableString string];
    NSString *ck = CodexCookies115();
    [s appendFormat:@"NSHTTPCookieStorage(115.com) cookies=%ld，长度=%ld\n", (long)[[NSHTTPCookieStorage sharedHTTPCookieStorage] cookies].count, (long)ck.length];
    [s appendFormat:@"NSHomeDirectory=%@\n", NSHomeDirectory()];
    [s appendFormat:@"[player]\n%@\n", CodexPlayerDiag()];
    @try {
        NSString *d1 = [NSString stringWithContentsOfFile:[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_class_shape.txt"] encoding:NSUTF8StringEncoding error:nil];
        if (d1.length) [s appendFormat:@"[shape]\n%@\n", CodexAbbrev(d1, 1200)];
        NSString *d2 = [NSString stringWithContentsOfFile:[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_vcs.txt"] encoding:NSUTF8StringEncoding error:nil];
        if (d2.length) [s appendFormat:@"[vcs]\n%@\n", CodexAbbrev(d2, 400)];
        NSString *d3 = [NSString stringWithContentsOfFile:[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_subsave.txt"] encoding:NSUTF8StringEncoding error:nil];
        if (d3.length) [s appendFormat:@"[subsave]\n%@\n", CodexTailAbbrev([d3 stringByReplacingOccurrencesOfString:@"\n" withString:@" | "], 2600)];
        NSString *d4 = [NSString stringWithContentsOfFile:[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_subtitle_shape.txt"] encoding:NSUTF8StringEncoding error:nil];
        if (d4.length) [s appendFormat:@"[subshape]\n%@\n", CodexAbbrev(d4, 3000)];
    } @catch (NSException *e) {}
    __block int pending = 2;
    void (^finish)(void) = ^{
        if (--pending == 0) dispatch_async(dispatch_get_main_queue(), ^{
            self.logView.text = s;
            UIPasteboard.generalPasteboard.string = s;   // 自动拷进剪贴板，不用再手动选字
            self.status.text = @"诊断完成（已自动复制到剪贴板，直接粘贴发送即可）";
        });
    };
    NSURLRequest *r1 = [NSURLRequest requestWithURL:[NSURL URLWithString:kSpace]];
    [[[NSURLSession sharedSession] dataTaskWithRequest:r1 completionHandler:^(NSData *d, NSURLResponse *resp, NSError *e) {
        NSString *t = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : @"";
        [s appendFormat:@"[space] HTTP %ld %@\n", (long)([resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1), CodexAbbrev(t ?: (e ? e.localizedDescription : @""), 260)];
        finish();
    }] resume];
    NSURLRequest *r2 = [NSURLRequest requestWithURL:[NSURL URLWithString:kTaskLists]];
    [[[NSURLSession sharedSession] dataTaskWithRequest:r2 completionHandler:^(NSData *d, NSURLResponse *resp, NSError *e) {
        NSString *t = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : @"";
        [s appendFormat:@"[task_lists] HTTP %ld %@\n", (long)([resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1), CodexAbbrev(t ?: (e ? e.localizedDescription : @""), 400)];
        finish();
    }] resume];
}
@end

#pragma mark - Subtitle search VC

@interface CodexSubVC : UIViewController <UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate>
@property (nonatomic, strong) UITextField *kwField;
@property (nonatomic, strong) UITableView *table;
@property (nonatomic, strong) UILabel *status;
@property (nonatomic, strong) NSArray *items;
@property (nonatomic, assign) BOOL searching;
- (void)saveSubtitleToCloud:(NSString *)subURL fileName:(NSString *)fn;
- (void)bindSubtitleToVideo:(NSString *)vpick cloudName:(NSString *)cloudName;
- (void)setUserSubtitle:(NSString *)sid pickcode:(NSString *)vpick title:(NSString *)title;
@end

@implementation CodexSubVC

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"在线字幕搜索（迅雷）";
    self.view.backgroundColor = [UIColor colorWithWhite:0.96 alpha:1];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"网盘目录" style:UIBarButtonItemStylePlain target:self action:@selector(onSetCid)];
    self.kwField = [[UITextField alloc] init];
    self.kwField.borderStyle = UITextBorderStyleRoundedRect;
    self.kwField.placeholder = @"输入片名或完整文件名";
    self.kwField.font = [UIFont systemFontOfSize:15];
    self.kwField.clearButtonMode = UITextFieldViewModeWhileEditing;
    self.kwField.returnKeyType = UIReturnKeySearch;
    self.kwField.delegate = self;
    [self.view addSubview:self.kwField];

    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    [btn setTitle:@"搜索字幕" forState:UIControlStateNormal];
    btn.backgroundColor = [UIColor colorWithRed:0.12 green:0.55 blue:0.95 alpha:1];
    [btn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:16];
    btn.layer.cornerRadius = 8;
    btn.tag = 201;
    [btn addTarget:self action:@selector(onSearch) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:btn];

    self.status = [[UILabel alloc] init];
    self.status.font = [UIFont systemFontOfSize:12];
    self.status.numberOfLines = 2;
    self.status.text = @"点「搜索字幕」查询迅雷字幕库；点结果即可下载保存到本机。";
    [self.view addSubview:self.status];

    self.table = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    self.table.dataSource = self;
    self.table.delegate = self;
    self.table.rowHeight = 54;
    self.table.layer.borderColor = [UIColor colorWithWhite:0.8 alpha:1].CGColor;
    self.table.layer.borderWidth = 1;
    self.table.layer.cornerRadius = 6;
    [self.view addSubview:self.table];
    self.items = @[];
}

- (void)refreshCidStatus {
    NSMutableString *why = [NSMutableString string];
    NSString *cid = CodexCurrentCid(why);
    self.status.text = cid ? [NSString stringWithFormat:@"当前网盘目录 cid=%@；字幕会存回该目录", cid]
                           : @"未识别当前网盘目录（可点右上角「网盘目录」手动填，或看「诊断」）";
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (self.navigationController.viewControllers.firstObject == self && !self.navigationItem.leftBarButtonItem) {
        self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"关闭" style:UIBarButtonItemStyleDone target:self action:@selector(onCloseSelf)];
    }
}
- (void)onCloseSelf { [self dismissViewControllerAnimated:YES completion:nil]; }

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (!self.kwField.text.length) {
        NSString *kw = [CodexSubVC currentPlayingKeyword];
        if (kw.length) self.kwField.text = kw;
    }
    [self refreshCidStatus];
}

- (void)onSetCid {
    NSString *cur = CodexDigits([[NSUserDefaults standardUserDefaults] stringForKey:@"codex_manual_cid"]) ?: @"";
    NSMutableString *why = [NSMutableString string];
    NSString *autoCid = CodexCurrentCid(why);
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"网盘目录 cid" message:[NSString stringWithFormat:@"自动识别：%@\n留空=自动；填了则固定存到该 cid 的目录。", autoCid ?: @"未识别"] preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.text = cur;
        tf.placeholder = autoCid ?: @"输入文件夹 cid";
        tf.keyboardType = UIKeyboardTypeNumberPad;
    }];
    [ac addAction:[UIAlertAction actionWithTitle:@"保存" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        NSString *t = ac.textFields.firstObject.text ?: @"";
        t = [t stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        // 只接受纯数字 cid；粘进路径/文字一律当没填（留空=自动）
        NSMutableString *dig = [NSMutableString string];
        for (NSUInteger i = 0; i < t.length; i++) { unichar ch = [t characterAtIndex:i]; if (ch >= '0' && ch <= '9') [dig appendFormat:@"%C", ch]; }
        t = dig.length >= 5 ? dig : @"";
        [[NSUserDefaults standardUserDefaults] setObject:t forKey:@"codex_manual_cid"];
        [[NSUserDefaults standardUserDefaults] synchronize];
        gDetectedCid = nil;
        [self refreshCidStatus];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

+ (NSString *)currentPlayingKeyword {
    @try {
        UIViewController *vc = gPlayerVC;
        if (!vc) return @"";
        id ps = nil;
        @try { ps = [vc valueForKey:@"playerService"]; } @catch (NSException *e) {}
        if (!ps) return @"";
        @try {
            id fn = [ps valueForKey:@"fileName"];
            if ([fn isKindOfClass:NSString.class] && [fn length]) return CodexStripExt(fn);
        } @catch (NSException *e) {}
        @try {
            id mi = [ps valueForKey:@"movieItem"];
            for (NSString *k in @[@"fileName", @"name", @"file_name", @"title"]) {
                @try {
                    id v = [mi valueForKey:k];
                    if ([v isKindOfClass:NSString.class] && [v length]) return CodexStripExt(v);
                } @catch (NSException *e) {}
            }
        } @catch (NSException *e) {}
    } @catch (NSException *e) {}
    return @"";
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width, h = self.view.bounds.size.height;
    CGFloat top = self.view.safeAreaInsets.top + 8, bottom = self.view.safeAreaInsets.bottom;
    self.kwField.frame = CGRectMake(12, top, w - 24 - 100, 38);
    UIButton *btn = [self.view viewWithTag:201];
    btn.frame = CGRectMake(w - 12 - 92, top, 92, 38);
    self.status.frame = CGRectMake(12, top + 44, w - 24, 34);
    self.table.frame = CGRectMake(12, top + 82, w - 24, MAX(60, h - top - 82 - bottom - 8));
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    [self onSearch];
    return YES;
}

- (void)onSearch {
    if (self.searching) return;
    [self.kwField resignFirstResponder];
    NSString *kw = [self.kwField.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!kw.length) { CodexToast(self.view, @"先输入关键词"); return; }
    self.searching = YES;
    self.status.text = [NSString stringWithFormat:@"正在搜索「%@」…", kw];
    NSString *urlStr = [kXunleiAPI stringByAppendingString:CodexEnc(kw)];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    req.timeoutInterval = 20;
    [req setValue:kSubUA forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"application/json, */*" forHTTPHeaderField:@"Accept"];
    __weak CodexSubVC *ws = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSArray *items = @[];
        NSString *msg = nil;
        if (error) msg = error.localizedDescription;
        id jo = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        if ([jo isKindOfClass:NSDictionary.class]) {
            NSInteger code = [jo[@"code"] respondsToSelector:@selector(integerValue)] ? [jo[@"code"] integerValue] : -1;
            NSString *result = [jo[@"result"] isKindOfClass:NSString.class] ? jo[@"result"] : @"";
            id arr = jo[@"data"];
            if (code == 0 && [result.lowercaseString isEqualToString:@"ok"] && [arr isKindOfClass:NSArray.class]) {
                items = (NSArray *)arr;
            } else if (!msg) {
                msg = [NSString stringWithFormat:@"接口返回异常 code=%ld result=%@ %@", (long)code, result, CodexAbbrev(jo ? [jo description] : @"", 160)];
            }
        } else if (!msg && data) {
            msg = [NSString stringWithFormat:@"返回无法解析：%@", CodexAbbrev([[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"", 160)];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            ws.searching = NO;
            ws.items = items;
            [ws.table reloadData];
            if (items.count) ws.status.text = [NSString stringWithFormat:@"找到 %lu 条字幕，点一条即可下载。", (unsigned long)items.count];
            else ws.status.text = msg.length ? [NSString stringWithFormat:@"没有结果：%@", msg] : @"没有找到字幕（换个关键词试试）。";
        });
    }] resume];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return self.items.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *cid = @"subcell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cid];
    if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cid];
    NSDictionary *o = self.items[indexPath.row];
    NSString *name = [o[@"name"] isKindOfClass:NSString.class] ? o[@"name"] : @"";
    NSString *extra = [o[@"extra_name"] isKindOfClass:NSString.class] ? o[@"extra_name"] : @"";
    NSString *ext = [o[@"ext"] isKindOfClass:NSString.class] ? o[@"ext"] : @"";
    double score = [o[@"score"] respondsToSelector:@selector(doubleValue)] ? [o[@"score"] doubleValue] : 0;
    cell.textLabel.text = name;
    cell.textLabel.font = [UIFont systemFontOfSize:14];
    cell.textLabel.numberOfLines = 1;
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ | %@ | score %.1f", extra, ext, score];
    cell.detailTextLabel.font = [UIFont systemFontOfSize:11];
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSDictionary *o = self.items[indexPath.row];
    NSString *urlStr = [o[@"url"] isKindOfClass:NSString.class] ? o[@"url"] : @"";
    if (!urlStr.length) { CodexToast(self.view, @"这条没有下载地址"); return; }
    NSString *name = [o[@"name"] isKindOfClass:NSString.class] ? o[@"name"] : @"subtitle";
    NSString *ext = [o[@"ext"] isKindOfClass:NSString.class] ? o[@"ext"] : @"srt";
    if (ext.length == 0) ext = @"srt";
    self.status.text = [NSString stringWithFormat:@"正在下载字幕：%@ …", name];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    req.timeoutInterval = 30;
    [req setValue:kSubUA forHTTPHeaderField:@"User-Agent"];
    __weak CodexSubVC *ws = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error || !data.length) {
                ws.status.text = [NSString stringWithFormat:@"下载失败：%@", error ? error.localizedDescription : @"空数据"];
                return;
            }
            if (data.length > 8 * 1024 * 1024) { ws.status.text = @"文件超过 8MB，已放弃"; return; }
            NSFileManager *fm = NSFileManager.defaultManager;
            NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/CodexSubtitles"];
            [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            // 迅雷返回的 name 常已带后缀（如 AKA-024.srt），再拼 .ext 会变成 AKA-024.srt.srt
            NSString *baseFn = CodexSafeFileName(name);
            NSString *suffix = [@"." stringByAppendingString:ext].lowercaseString;
            NSString *fn = [baseFn.lowercaseString hasSuffix:suffix] ? baseFn : [baseFn stringByAppendingPathExtension:ext];
            NSString *path = [dir stringByAppendingPathComponent:fn];
            NSError *we = nil;
            BOOL ok = [data writeToFile:path options:NSDataWritingAtomic error:&we];
            if (!ok) { ws.status.text = [NSString stringWithFormat:@"保存失败：%@", we.localizedDescription]; return; }
            ws.status.text = [NSString stringWithFormat:@"已下载 %lu 字节 → 本机 Documents/CodexSubtitles/%@，正在存回网盘当前目录…", (unsigned long)data.length, fn];
            [ws saveSubtitleToCloud:urlStr fileName:fn];
        });
    }] resume];
}

- (void)saveSubtitleToCloud:(NSString *)subURL fileName:(NSString *)fn {
    NSString *cid = CodexCurrentCid(nil);
    if (!cid.length) {
        self.status.text = @"字幕已存本机；但未识别网盘目录 cid，未存回网盘（点右上角「网盘目录」可手动填）";
        return;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *localPath = [NSHomeDirectory() stringByAppendingPathComponent:
                           [@"Documents/CodexSubtitles" stringByAppendingPathComponent:fn]];
    NSData *data = [fm contentsAtPath:localPath];
    if (!data.length) {
        self.status.text = @"本机字幕文件读取失败，无法上传";
        return;
    }
    NSDictionary *meta = CodexCurrentVideoMeta();
    NSString *vfn = [meta[@"fileName"] isKindOfClass:NSString.class] ? meta[@"fileName"] : @"";
    NSString *vpick = [meta[@"pickcode"] isKindOfClass:NSString.class] ? meta[@"pickcode"] : @"";
    NSString *ext = fn.pathExtension.length ? fn.pathExtension.lowercaseString : @"srt";
    // 上传到网盘的名字与视频同名（仅扩展名换成字幕扩展名），115 才会当成该视频的外挂字幕自动识别
    NSString *vbase = vfn.length ? CodexStripExt(vfn) : CodexStripExt(fn);
    if (!vbase.length) vbase = CodexStripExt(fn);
    NSString *cloudName = [vbase stringByAppendingPathExtension:ext] ?: fn;
    CodexSubSaveLog([NSString stringWithFormat:@"[%s] v19 upload start cid=%@ local=%@ cloud=%@ videoPick=%@ vfn=%@ size=%lu meta=%@\n",
                     __TIME__, cid, fn, cloudName, vpick.length ? vpick : @"-", vfn.length ? vfn : @"-", (unsigned long)data.length, meta]);
    self.status.text = [NSString stringWithFormat:@"正在把 %@ 上传到网盘当前目录…", cloudName];
    Codex115Uploader *up = [Codex115Uploader new];
    up.cid = cid;
    up.fileName = cloudName;
    up.cloudName = cloudName;
    up.fileData = data;
    up.fileid = CodexHexUpper(CodexSHA1Data(data));
    __weak CodexSubVC *ws = self;
    up.completion = ^(BOOL ok, NSString *msg) {
        if (!ws) return;
        if (!ok) {
            ws.status.text = [NSString stringWithFormat:@"存回网盘失败：%@（本地已保存 %@）", msg ?: @"", fn];
            CodexToast(ws.view, @"本地已下载，上传网盘失败");
            return;
        }
        ws.status.text = [NSString stringWithFormat:@"已上传 %@ 到当前目录，正在关联并设为该视频默认字幕…", cloudName];
        void (^afterAssoc)(void) = ^{
            if (vpick.length) {
                [ws bindSubtitleToVideo:vpick cloudName:cloudName];
                return;
            }
            if (vfn.length) {
                // 用文件列表接口按文件名反查视频 pickcode
                CodexFindFileInFolder(cid, vfn, ^(NSString *pick, NSString *vfid) {
                    if (pick.length) [ws bindSubtitleToVideo:pick cloudName:cloudName];
                    else ws.status.text = [NSString stringWithFormat:@"已上传 %@ 到网盘当前目录（未取到视频 pickcode，退出重进视频后在字幕列表里选择即可）", cloudName];
                });
                return;
            }
            ws.status.text = [NSString stringWithFormat:@"已上传 %@ 到网盘当前目录（未取到视频 pickcode，退出重进视频后在字幕列表里选择即可）", cloudName];
        };
        void (^associateWithFid)(NSString *) = ^(NSString *fid) {
            if (fid.length) [ws addCaptionMapFile:fid then:afterAssoc];
            else afterAssoc();
        };
        if (up.uploadedFileID.length) {
            associateWithFid(up.uploadedFileID);
        } else {
            // v19：秒传(status=2)或 OSS 回调没给 file_id 时，从当前目录文件列表里按字幕文件名查 fid，再调 add_caption_map
            CodexFindFileInFolder(cid, cloudName, ^(NSString *spick, NSString *sfid) {
                CodexSubSaveLog([NSString stringWithFormat:@"[sub fid lookup] cloud=%@ pick=%@ fid=%@\n", cloudName, spick.length ? spick : @"-", sfid.length ? sfid : @"-"]);
                associateWithFid(sfid);
            });
        }
    };
    [up start];
}

// v18：把刚上传的字幕文件关联成 115 字幕记录（网页版「添加字幕→115文件」走的接口），之后 movies/subtitle 才能列出并设默认
- (void)addCaptionMapFile:(NSString *)fileId then:(void (^)(void))then {
    if (!fileId.length) { if (then) then(); return; }
    NSString *body = [NSString stringWithFormat:@"file_ids=%@&type=2", CodexEnc(fileId)];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://webapi.115.com/movies/add_caption_map"]];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 20;
    [req setValue:kUploadUA forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"application/json, text/plain, */*" forHTTPHeaderField:@"Accept"];
    [req setValue:@"XMLHttpRequest" forHTTPHeaderField:@"X-Requested-With"];
    NSString *ck = CodexCookies115();
    if (ck.length) [req setValue:ck forHTTPHeaderField:@"Cookie"];
    req.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSString *txt = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
        NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1;
        CodexSubSaveLog([NSString stringWithFormat:@"[add_caption_map] HTTP %ld fileId=%@ resp=%@\n", (long)code, fileId, CodexAbbrev(txt, 600)]);
        dispatch_async(dispatch_get_main_queue(), ^{ if (then) then(); });
    }] resume];
}

- (void)bindSubtitleToVideo:(NSString *)vpick cloudName:(NSString *)cloudName {
    [self bindSubtitleToVideo:vpick cloudName:cloudName attempt:0];
}

- (void)bindSubtitleToVideo:(NSString *)vpick cloudName:(NSString *)cloudName attempt:(NSInteger)attempt {
    if (!vpick.length) {
        self.status.text = [NSString stringWithFormat:@"已上传 %@ 到网盘当前目录（未取到视频 pickcode，重新打开视频在字幕列表里选择即可）", cloudName];
        return;
    }
    NSString *url = [NSString stringWithFormat:@"https://webapi.115.com/movies/subtitle?pickcode=%@", CodexEnc(vpick)];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    req.timeoutInterval = 20;
    [req setValue:kUploadUA forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"application/json, text/plain, */*" forHTTPHeaderField:@"Accept"];
    NSString *ck = CodexCookies115();
    if (ck.length) [req setValue:ck forHTTPHeaderField:@"Cookie"];
    __weak CodexSubVC *ws = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSString *txt = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
        CodexSubSaveLog([NSString stringWithFormat:@"[subtitle list] HTTP %ld resp=%@\n",
                         (long)([resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1), CodexAbbrev(txt, 600)]);
        id jo = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        NSDictionary *root = [jo isKindOfClass:NSDictionary.class] ? jo : @{};
        NSDictionary *d = [root[@"data"] isKindOfClass:NSDictionary.class] ? root[@"data"] : @{};
        NSMutableArray *merged = [NSMutableArray array];
        if ([d[@"list"] isKindOfClass:NSArray.class]) [merged addObjectsFromArray:d[@"list"]];
        if ([d[@"autoload"] isKindOfClass:NSArray.class]) [merged addObjectsFromArray:d[@"autoload"]];
        NSArray *list = merged;
        NSString *sid = nil, *title = nil;
        NSString *baseName = CodexStripExt(cloudName).lowercaseString;
        for (id it in list) {
            if (![it isKindOfClass:NSDictionary.class]) continue;
            NSString *fn2 = it[@"file_name"];
            if (![fn2 isKindOfClass:NSString.class]) fn2 = @"";
            NSString *tt = it[@"title"];
            if (![tt isKindOfClass:NSString.class]) tt = @"";
            NSString *sidRaw = it[@"sid"];
            NSString *sidStr = [sidRaw isKindOfClass:NSString.class] ? (NSString *)sidRaw : ([sidRaw isKindOfClass:NSNumber.class] ? [(NSNumber *)sidRaw stringValue] : @"");
            if (!sidStr.length) continue;
            NSString *fnl = fn2.lowercaseString, *ttl = tt.lowercaseString;
            if ([fnl isEqualToString:cloudName.lowercaseString] || [ttl isEqualToString:cloudName.lowercaseString] || [ttl isEqualToString:baseName] || (baseName.length && [fnl isEqualToString:[baseName stringByAppendingPathExtension:@"srt"]])) {
                sid = sidStr; title = tt.length ? tt : fn2;
                break;
            }
        }
        if (!sid.length) {
            // 没有完全同名时，退而取列表里第一个外挂 srt（is_caption_map=1 或 file_name 以 .srt 结尾）
            for (id it in list) {
                if (![it isKindOfClass:NSDictionary.class]) continue;
                NSString *fn2 = it[@"file_name"];
                if (![fn2 isKindOfClass:NSString.class]) fn2 = @"";
                id cm = it[@"is_caption_map"];
                BOOL mapped = [cm respondsToSelector:@selector(intValue)] && [cm intValue] == 1;
                id sidRaw = it[@"sid"];
                NSString *sidStr = [sidRaw isKindOfClass:NSString.class] ? (NSString *)sidRaw : ([sidRaw isKindOfClass:NSNumber.class] ? [(NSNumber *)sidRaw stringValue] : @"");
                if (sidStr.length && (mapped || [fn2.lowercaseString hasSuffix:@".srt"])) {
                    sid = sidStr; title = fn2.length ? fn2 : @"srt";
                    break;
                }
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!sid.length) {
                // v19：add_caption_map 之后服务端可能有短暂延迟，重试几次再放弃
                if (attempt < 3) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        [ws bindSubtitleToVideo:vpick cloudName:cloudName attempt:attempt + 1];
                    });
                    return;
                }
                ws.status.text = [NSString stringWithFormat:@"已上传 %@ 到网盘目录，但字幕列表暂未出现（可退出重进视频再看字幕列表）", cloudName];
                return;
            }
            [ws setUserSubtitle:sid pickcode:vpick title:title ?: cloudName];
        });
    }] resume];
}

- (void)setUserSubtitle:(NSString *)sid pickcode:(NSString *)vpick title:(NSString *)title {
    NSString *body = [NSString stringWithFormat:@"pick_code=%@&sid=%@&action=set", CodexEnc(vpick), CodexEnc(sid)];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://webapi.115.com/movies/user_subtitle"]];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 20;
    [req setValue:kUploadUA forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"application/json, text/plain, */*" forHTTPHeaderField:@"Accept"];
    [req setValue:@"XMLHttpRequest" forHTTPHeaderField:@"X-Requested-With"];
    NSString *ck = CodexCookies115();
    if (ck.length) [req setValue:ck forHTTPHeaderField:@"Cookie"];
    req.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];
    __weak CodexSubVC *ws = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSString *txt = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
        NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)resp statusCode] : -1;
        CodexSubSaveLog([NSString stringWithFormat:@"[user_subtitle set] HTTP %ld resp=%@\n", (long)code, CodexAbbrev(txt, 300)]);
        id jo = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        BOOL ok = ([jo isKindOfClass:NSDictionary.class] && [jo[@"state"] respondsToSelector:@selector(boolValue)] && [jo[@"state"] boolValue]);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) {
                ws.status.text = [NSString stringWithFormat:@"已上传并设为当前视频的默认字幕：%@（退出重进视频即自动加载）", title];
                CodexToast(ws.view, @"字幕已存回网盘并设为默认字幕");
            } else {
                ws.status.text = [NSString stringWithFormat:@"已上传字幕文件，但设为默认字幕失败(HTTP %ld)：%@", (long)code, CodexAbbrev(txt, 140)];
                CodexToast(ws.view, @"字幕已存入网盘");
            }
        });
    }] resume];
}
@end

#pragma mark - About VC + Home VC

@interface CodexAboutVC : UIViewController
@end
@implementation CodexAboutVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"关于";
    self.view.backgroundColor = UIColor.whiteColor;
    UITextView *tv = [[UITextView alloc] init];
    tv.editable = NO;
    tv.font = [UIFont systemFontOfSize:14];
    tv.text = @"115 增强（Codex115）\n\n1. 云下载：可一次粘贴 100 条以上链接，自动按 100 条一批提交（115 网页接口单次上限），下一批自动接续。\n2. 在线字幕搜索：使用迅雷字幕库搜索，自动带出当前播放的文件名，点结果下载 srt 到本机 Documents/CodexSubtitles。\n\n接口：115.com/web/lixian add_task_urls；api-shoulei-ssl.xunlei.com/oracle/subtitle";
    tv.frame = CGRectInset(self.view.bounds, 16, 16);
    tv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:tv];
}
@end

@interface CodexHomeVC : UITableViewController
@end
@implementation CodexHomeVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"115 增强";
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"完成" style:UIBarButtonItemStyleDone target:self action:@selector(onClose)];
}
- (void)onClose { [self dismissViewControllerAnimated:YES completion:nil]; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return 3; }
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    if (indexPath.row == 0) { cell.textLabel.text = @"云下载（自动分批 >100）"; cell.detailTextLabel.text = @"粘贴链接批量提交，每批 100 条自动接续"; }
    else if (indexPath.row == 1) { cell.textLabel.text = @"在线字幕搜索（迅雷）"; cell.detailTextLabel.text = @"搜索字幕并下载到本机"; }
    else { cell.textLabel.text = @"关于 / 说明"; }
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    return cell;
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    UIViewController *vc = nil;
    if (indexPath.row == 0) vc = [CodexCloudVC new];
    else if (indexPath.row == 1) vc = [CodexSubVC new];
    else vc = [CodexAboutVC new];
    [self.navigationController pushViewController:vc animated:YES];
}
@end

#pragma mark - v14: native subtitle page entry + subtitle runtime dump

static __weak UIViewController *gSubHostVC = nil;

@interface CodexSubLauncher : NSObject
+ (instancetype)shared;
- (void)tapOnlineSub:(UIButton *)b;
@end
@implementation CodexSubLauncher
+ (instancetype)shared { static CodexSubLauncher *s = nil; if (!s) s = [CodexSubLauncher new]; return s; }
- (void)tapOnlineSub:(UIButton *)b {
    UIViewController *host = gSubHostVC;
    if (!host || host.view.window == nil) {
        for (UIWindow *w in UIApplication.sharedApplication.windows) {
            if (w == gOverlayWindow) continue;
            if (w.rootViewController) { host = w.rootViewController; break; }
        }
    }
    if (!host) return;
    while (host.presentedViewController) host = host.presentedViewController;
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[CodexSubVC new]];
    nav.modalPresentationStyle = UIModalPresentationOverFullScreen;
    [host presentViewController:nav animated:YES completion:nil];
}
@end

// 在 115 原生「字幕设置」页（PersonalCloud.VideoSubtileViewController）顶上补一个「在线搜索字幕」按钮（原生只带 手机文件/115文件 两种来源，缺在线搜索）
static void CodexInjectSubtitleEntry(UIViewController *vc) {
    @try {
        UIView *v = vc.view;
        if (!v) return;
        gSubHostVC = vc;
        if ([v viewWithTag:0x1155B]) return;
        UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
        btn.tag = 0x1155B;
        [btn setTitle:@"在线搜索字幕" forState:UIControlStateNormal];
        btn.titleLabel.font = [UIFont boldSystemFontOfSize:14];
        [btn setTitleColor:[UIColor colorWithRed:0.35 green:0.7 blue:1.0 alpha:1] forState:UIControlStateNormal];
        btn.backgroundColor = [UIColor colorWithWhite:0.12 alpha:0.92];
        btn.layer.cornerRadius = 15;
        btn.layer.borderWidth = 1;
        btn.layer.borderColor = [UIColor colorWithRed:0.2 green:0.55 blue:0.95 alpha:1].CGColor;
        CGFloat top = 44;
        if (@available(iOS 11.0, *)) { if (v.safeAreaInsets.top > 20) top = v.safeAreaInsets.top; }
        btn.frame = CGRectMake(14, top + 8, 120, 32);
        btn.autoresizingMask = UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleBottomMargin;
        [btn addTarget:[CodexSubLauncher shared] action:@selector(tapOnlineSub:) forControlEvents:UIControlEventTouchUpInside];
        [v addSubview:btn];
        [v bringSubviewToFront:btn];
    } @catch (NSException *e) {}
}

static void CodexDumpSubtitleClasses(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;
    @try {
        NSMutableString *s = [NSMutableString string];
        int total = objc_getClassList(NULL, 0);
        if (total <= 0) return;
        Class *all = (Class *)malloc(sizeof(Class) * (size_t)total);
        if (!all) return;
        total = objc_getClassList(all, total);
        for (int i = 0; i < total; i++) {
            const char *nm = class_getName(all[i]);
            if (!nm) continue;
            if (!(strstr(nm, "Subtitle") || strstr(nm, "Subtile"))) continue;
            NSString *cn = [NSString stringWithUTF8String:nm];
            [s appendFormat:@"=== %@\n", cn];
            unsigned n = 0;
            Method *ms = class_copyMethodList(all[i], &n);
            for (unsigned j = 0, cnt = 0; j < n && cnt < 60; j++, cnt++) [s appendFormat:@"%@ ", NSStringFromSelector(method_getName(ms[j]))];
            if (ms) free(ms);
            [s appendString:@"\n--ivars: "];
            unsigned vn = 0;
            Ivar *ivs = class_copyIvarList(all[i], &vn);
            for (unsigned j = 0; j < vn && j < 40; j++) { const char *v = ivar_getName(ivs[j]); if (v) [s appendFormat:@"%s ", v]; }
            if (ivs) free(ivs);
            [s appendString:@"\n"];
        }
        free(all);
        NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_subtitle_shape.txt"];
        [s writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } @catch (NSException *e) {}
}

static void CodexSubSaveLog(NSString *s) {
    @try {
        NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_subsave.txt"];
        if (![[NSFileManager defaultManager] fileExistsAtPath:p]) {
            [s writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:p];
            [fh seekToEndOfFile];
            [fh writeData:[s dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    } @catch (NSException *e) {}
}

#pragma mark - Entry / hooks

static NSMutableArray *gRecentVCs = nil;
static NSMutableSet *gDumpedCls = nil;

static void CodexDumpClassShape(NSString *cn) {
    if (!gDumpedCls) gDumpedCls = [NSMutableSet set];
    if ([gDumpedCls containsObject:cn]) return;
    BOOL want = ([cn containsString:@"Subtitle"] || [cn containsString:@"Player"] || [cn containsString:@"Pop"]);
    if (!want) return;
    [gDumpedCls addObject:cn];
    Class cls = NSClassFromString(cn);
    if (!cls) return;
    NSMutableString *s = [NSMutableString stringWithFormat:@"=== %@\n", cn];
    unsigned int n = 0;
    Method *ms = class_copyMethodList(cls, &n);
    for (unsigned i = 0; i < n; i++) [s appendFormat:@"%@ ", NSStringFromSelector(method_getName(ms[i]))];
    if (ms) free(ms);
    [s appendString:@"\n--ivars: "];
    unsigned int vn = 0;
    Ivar *ivs = class_copyIvarList(cls, &vn);
    for (unsigned i = 0; i < vn; i++) { const char *nm = ivar_getName(ivs[i]); if (nm) [s appendFormat:@"%s ", nm]; }
    if (ivs) free(ivs);
    [s appendString:@"\n"];
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_class_shape.txt"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
        [s writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } else {
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
        [fh seekToEndOfFile];
        [fh writeData:[s dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }
}

static void CodexTrackVC(NSString *cn) {
    if (!gRecentVCs) gRecentVCs = [NSMutableArray array];
    [gRecentVCs addObject:cn];
    if (gRecentVCs.count > 24) [gRecentVCs removeObjectAtIndex:0];
    NSString *txt = [gRecentVCs componentsJoinedByString:@"\n"];
    NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex_vcs.txt"];
    [txt writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
    CodexDumpClassShape(cn);
}

@interface UIViewController (CodexHook)
@end
@implementation UIViewController (CodexHook)
+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        CodexSwz(self, @selector(viewDidAppear:), @selector(codex_viewDidAppear:));
    });
}
- (void)codex_viewDidAppear:(BOOL)animated {
    [self codex_viewDidAppear:animated]; // calls original
    @try {
        NSString *cn = NSStringFromClass([self class]);
        gSeenAnyVC = cn;
        CodexTrackVC(cn);
        // 宽匹配：类名含 Player 的页面都记下来（真实类名可能不是 VideoPlayerViewController）
        if ([cn containsString:@"VideoPlayerViewController"] || [cn containsString:@"VideoPlayingViewController"]
            || ([cn containsString:@"Player"] && ([cn containsString:@"Controller"] || [cn containsString:@"ViewController"]))) {
            CodexDetectOnPlayer(self);
        }
        // v14：115 原生「字幕设置」页顶上补「在线搜索字幕」入口
        if ([cn containsString:@"VideoSubtileViewController"] || [cn containsString:@"VideoSubtitleViewController"]) {
            CodexInjectSubtitleEntry(self);
        }
        CodexEnsureOverlay();
    } @catch (NSException *e) {
        CodexDiag([NSString stringWithFormat:@"EXC appear: %@ %@", e.name, e.reason]);
    }
}
@end

// ---------------- overlay window + floating button (v2) ----------------
@interface CodexPassView : UIView
@end
@implementation CodexPassView
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *v = [super hitTest:point withEvent:event];
    return (v == self) ? nil : v; // 空白区域点击穿透到下层窗口
}
@end

// 关键：UIView.hitTest 在子视图都返回 nil 时会把“窗口自身”当命中的视图返回，导致透明窗口吃掉所有点击。
// 必须让 overlay 窗口在没点到按钮时返回 nil，触摸才会继续派发给下层（App 本体）窗口。
@interface CodexOverlayWindow : UIWindow
@end
@implementation CodexOverlayWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *v = [super hitTest:point withEvent:event];
    if (v == nil || v == self || v == self.rootViewController.view) return nil;
    return v;
}
@end

@interface CodexOverlayVC : UIViewController
@end
@implementation CodexOverlayVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view = [[CodexPassView alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.view.backgroundColor = UIColor.clearColor;
    self.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
}
@end

static UIWindow *gOverlayWindow = nil;   // 必须强引用，否则窗口建完即释放（v2/v3 看不见球的原因）
static UIViewController *gOverlayVC = nil;
static BOOL gCodexOk = NO;
static BOOL gCodexAlerted = NO;
static int gCodexTicks = 0;

@interface CodexFabTarget : NSObject
+ (instancetype)shared;
- (void)tapped:(UIButton *)sender;
@end
@implementation CodexFabTarget
+ (instancetype)shared {
    static CodexFabTarget *s = nil;
    if (!s) s = [CodexFabTarget new];
    return s;
}
- (void)tapped:(UIButton *)sender {
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[CodexHomeVC new]];
    nav.modalPresentationStyle = UIModalPresentationOverFullScreen; // 保留悬浮层自己的视图，橙色球一直在
    nav.modalPresentationCapturesStatusBarAppearance = NO;
    // 优先：由悬浮层自己的 rootVC 弹出（悬浮层层级最高，播放页/全屏页上也能正常弹）
    UIViewController *ovc = gOverlayVC;
    if (ovc && ovc.view.window) {
        UIViewController *top = ovc;
        while (top.presentedViewController) top = top.presentedViewController;
        [top presentViewController:nav animated:YES completion:nil];
        return;
    }
    // 兜底：找层级最高的普通窗口
    UIWindow *best = nil;
    for (UIWindow *w in UIApplication.sharedApplication.windows) {
        if (w == gOverlayWindow) continue;
        if (w.hidden || w.alpha < 0.01) continue;
        if (w.windowLevel >= UIWindowLevelAlert) continue;
        if (!w.rootViewController) continue;
        if (!best || w.windowLevel > best.windowLevel) best = w;
    }
    if (!best) return;
    UIViewController *top = best.rootViewController;
    while (top.presentedViewController) top = top.presentedViewController;
    [top presentViewController:nav animated:YES completion:nil];
}
@end

static void CodexDiag(NSString *line) {
    static NSString *last = nil;
    if ([last isEqualToString:line]) return; // 状态不变不重复写
    last = [line copy];
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    NSString *path = [dir stringByAppendingPathComponent:@"codex115_diag.txt"];
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm fileExistsAtPath:path]) {
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } else {
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
        [fh seekToEndOfFile];
        [fh writeData:[[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }
}

static void CodexEnsureOverlay(void);

static void CodexEnsureOverlayInner(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ CodexEnsureOverlay(); });
        return;
    }
    UIApplication *app = UIApplication.sharedApplication;
    if (!app) { CodexDiag(@"app=nil"); return; }
    // 找一个可见窗口（取窗口层级最高的那个：播放页可能会自己建一个更高层级的窗口，用它的 windowScene 才能盖住它）
    UIWindow *host = nil;
    CGFloat topLevel = UIWindowLevelNormal;
    NSMutableString *wsdesc = [NSMutableString string];
    for (UIWindow *w in app.windows) {
        [wsdesc appendFormat:@"[lvl=%.0f hid=%d alpha=%.2f %@]", w.windowLevel, (int)w.hidden, w.alpha, NSStringFromClass(w.class)];
        if (w == gOverlayWindow) continue;
        if (w.hidden || w.alpha < 0.01) continue;
        if (!(w.bounds.size.width > 0 && w.bounds.size.height > 0)) continue;
        // v11：跳过系统键盘/输入相关窗口。否则一打字键盘窗口成了“最高窗口”，悬浮层会跟着它换场景/抬层级而消失
        NSString *wcn = NSStringFromClass(w.class);
        if ([wcn containsString:@"Keyboard"] || [wcn containsString:@"TextEffects"] || [wcn containsString:@"InputWindow"]
            || [wcn containsString:@"StatusBar"] || [wcn containsString:@"Privacy"]) continue;
        if (!host || w.windowLevel > topLevel) { host = w; topLevel = w.windowLevel; }
    }
    if (!host) { CodexDiag([NSString stringWithFormat:@"nohost win=%@", wsdesc]); return; }

    UIWindow *ov = gOverlayWindow;
    if (!ov) {
        ov = [[CodexOverlayWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
        ov.windowLevel = UIWindowLevelAlert - 1;
        ov.backgroundColor = UIColor.clearColor;
        ov.rootViewController = [CodexOverlayVC new];
        gOverlayVC = ov.rootViewController;
        gOverlayWindow = ov;                       // 强引用持有
    }
    // 永远压在当前最高窗口之上（播放器窗口层级别比 Alert-1 高时，之前球会被盖住）
    CGFloat wantLevel = MAX(UIWindowLevelAlert - 1, topLevel + 1);
    if (ov.windowLevel != wantLevel) ov.windowLevel = wantLevel;
    if (@available(iOS 13.0, *)) {
        // 只在宿主窗口属于“前台活跃场景”时才跟随，避免被挪到别的场景里看不见
        if (host.windowScene && host.windowScene.activationState == UISceneActivationStateForegroundActive && ov.windowScene != host.windowScene) ov.windowScene = host.windowScene;
    }
    if (ov.hidden) ov.hidden = NO;

    // 若 overlay 窗口没能挂到 windowScene 上（windowScene 仍为空），退一步：把悬浮球直接加进宿主窗口（最顶层）
    UIView *container = ov;
    NSString *where = @"overlay";
    if (@available(iOS 13.0, *)) {
        if (ov.windowScene == nil) { container = host; where = @"hostwin"; }
    }
    // 容器变了（overlay <-> hostwin）就把球搬过去
    UIButton *oldFab = (UIButton *)[container viewWithTag:0x115FAB];
    if (!oldFab && gOverlayWindow) {
        UIButton *mf = (UIButton *)[gOverlayWindow viewWithTag:0x115FAB];
        if (mf && mf.superview != container) { [container addSubview:mf]; oldFab = mf; }
    }

    UIButton *fab = (UIButton *)[container viewWithTag:0x115FAB];
    if (!fab) {
        CGFloat w = 58;
        fab = [UIButton buttonWithType:UIButtonTypeCustom];
        fab.tag = 0x115FAB;
        fab.backgroundColor = [UIColor colorWithRed:1.0 green:0.55 blue:0.1 alpha:0.92];
        fab.layer.cornerRadius = w / 2;
        fab.layer.shadowColor = UIColor.blackColor.CGColor;
        fab.layer.shadowOpacity = 0.35;
        fab.layer.shadowOffset = CGSizeMake(0, 2);
        fab.layer.shadowRadius = 4;
        fab.titleLabel.font = [UIFont boldSystemFontOfSize:13];
        fab.titleLabel.numberOfLines = 2;
        fab.titleLabel.textAlignment = NSTextAlignmentCenter;
        [fab setTitle:@"115\n增强" forState:UIControlStateNormal];
        [fab setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        [fab addTarget:[CodexFabTarget shared] action:@selector(tapped:) forControlEvents:UIControlEventTouchUpInside];
        [container addSubview:fab];
    }
    CGFloat sw = container.bounds.size.width, sh = container.bounds.size.height;
    CGRect f = fab.frame;
    f.size = CGSizeMake(58, 58);
    if (f.origin.x <= 0 || f.origin.x > sw) f.origin.x = sw - 58 - 6;
    if (f.origin.y <= 0 || f.origin.y > sh - 60) f.origin.y = 140;
    if (fab.superview != container) [container addSubview:fab]; // 被挤出窗口（如弹了全屏页/键盘）就重新挂回去
    if (fab.hidden) fab.hidden = NO;
    if (fab.alpha < 0.9) fab.alpha = 1.0;
    fab.frame = f;
    [container bringSubviewToFront:fab];
    gCodexOk = YES;
    CodexDiag([NSString stringWithFormat:@"ok where=%@ ovHidden=%d lvl=%.0f scene=%d fab=%@ win=%@", where, (int)ov.hidden, ov.windowLevel, (int)(ov.windowScene != nil), NSStringFromCGRect(fab.frame), wsdesc]);
}

static void CodexShowFallbackAlert(void) {
    if (gCodexAlerted) return;
    gCodexAlerted = YES;
    UIApplication *app = UIApplication.sharedApplication;
    UIViewController *top = nil;
    for (UIWindow *w in app.windows) {
        if (w.windowLevel >= UIWindowLevelAlert) continue;
        if (w.rootViewController) { top = w.rootViewController; break; }
    }
    if (!top) return;
    while (top.presentedViewController) top = top.presentedViewController;
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/codex115_diag.txt"];
    NSString *txt = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!txt.length) txt = @"(诊断文件为空)";
    if (txt.length > 900) txt = [txt substringFromIndex:txt.length - 900];
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"115增强 已加载，但悬浮球未出现" message:txt preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"复制诊断" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) { UIPasteboard.generalPasteboard.string = txt; }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];
    [top presentViewController:ac animated:YES completion:nil];
}

static void CodexEnsureOverlay(void) {
    @try { CodexEnsureOverlayInner(); }
    @catch (NSException *e) { CodexDiag([NSString stringWithFormat:@"EXC ensure: %@ %@", e.name, e.reason]); }
}

__attribute__((constructor)) static void Codex115Init(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        @try {
        CodexDiag([NSString stringWithFormat:@"ctor uid=%@ home=%@", NSHomeDirectory(), NSBundle.mainBundle.bundleIdentifier]);
        // 1 秒一次的自检：确保悬浮球浮在最上层（独立 overlay 窗口，带 windowScene）
        NSTimer *t = [NSTimer timerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *timer) {
            CodexEnsureOverlay();
            gCodexTicks++;
            if (!gCodexOk && !gCodexAlerted && gCodexTicks >= 12) CodexShowFallbackAlert();
        }];
        [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
        for (int i = 0; i < 6; i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)((0.5 + i * 0.5) * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                CodexEnsureOverlay();
            });
        }
        [[NSNotificationCenter defaultCenter] addObserverForName:UIWindowDidBecomeKeyNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            CodexEnsureOverlay();
        }];
        [[NSNotificationCenter defaultCenter] addObserverForName:UIWindowDidBecomeVisibleNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            CodexEnsureOverlay();
        }];
        } @catch (NSException *e) {
            CodexDiag([NSString stringWithFormat:@"EXC ctor: %@ %@", e.name, e.reason]);
        }
    });
}