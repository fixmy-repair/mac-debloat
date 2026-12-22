#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <unistd.h>

@interface NSObject (UAFConfiguration)

+ (id)defaultManager;

- (id)getAssetSetUsagesForUsageAlias:(NSString *)alias
                    usageAliasValue:(NSString *)value;

@end

static NSString *currentBuild(void)
{
    NSTask *task = [[NSTask alloc] init];
    NSPipe *pipe = [NSPipe pipe];

    task.executableURL = [NSURL fileURLWithPath:
        @"/usr/bin/sw_vers"];

    task.arguments = @[@"-buildVersion"];
    task.standardOutput = pipe;

    NSError *error = nil;

    if (![task launchAndReturnError:&error])
        return nil;

    NSData *data = [
        pipe.fileHandleForReading readDataToEndOfFile
    ];

    [task waitUntilExit];

    if (task.terminationStatus != 0)
        return nil;

    NSString *output = [[NSString alloc]
        initWithData:data
        encoding:NSUTF8StringEncoding];

    return [output stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

static int fail(NSString *message, int code)
{
    fprintf(stderr, "%s\n", message.UTF8String);
    return code;
}

int main(int argc, const char *argv[])
{
    @autoreleasepool {

        if (argc != 3)
            return fail(
                @"Usage: resolve-alias ALIAS VALUE", 1
            );

        if (geteuid() == 0)
            return fail(
                @"Run as the desktop user", 2
            );

        NSString *build = currentBuild();

        if (![build isEqualToString:@"26B118"])
            return fail(
                @"Unsupported macOS build", 3
            );

        NSString *alias = @(argv[1]);
        NSString *value = @(argv[2]);

        if (!alias.length || !value.length)
            return fail(
                @"Empty alias or value", 4
            );

        void *handle = dlopen(
            "/System/Library/PrivateFrameworks/"
            "UnifiedAssetFramework.framework/"
            "UnifiedAssetFramework",
            RTLD_NOW | RTLD_LOCAL
        );

        if (!handle)
            return fail(
                @"UnifiedAssetFramework unavailable", 5
            );

        Class cls = NSClassFromString(
            @"UAFConfigurationManager"
        );

        if (!cls ||
            ![cls respondsToSelector:
                @selector(defaultManager)])
            return fail(
                @"Configuration manager unavailable", 6
            );

        @try {
            id manager = [cls defaultManager];

            SEL selector = @selector(
                getAssetSetUsagesForUsageAlias:
                usageAliasValue:
            );

            NSMethodSignature *signature =
                [manager methodSignatureForSelector:
                    selector];

            if (!signature ||
                signature.numberOfArguments != 4 ||
                signature.methodReturnType[0] != '@' ||
                [signature getArgumentTypeAtIndex:2][0] != '@' ||
                [signature getArgumentTypeAtIndex:3][0] != '@')
                return fail(
                    @"Unexpected method signature", 7
                );

            id result = [
                manager getAssetSetUsagesForUsageAlias:alias
                usageAliasValue:value
            ];

            if (![result isKindOfClass:
                    NSDictionary.class])
                return fail(
                    @"Unexpected resolution result", 8
                );

            NSDictionary *report = @{
                @"schemaVersion": @1,
                @"build": build,
                @"alias": alias,
                @"value": value,
                @"assetSets": result
            };

            if (![NSJSONSerialization
                    isValidJSONObject:report])
                return fail(
                    @"Result is not JSON-compatible", 9
                );

            NSError *error = nil;

            NSData *json = [
                NSJSONSerialization
                dataWithJSONObject:report
                options:NSJSONWritingPrettyPrinted |
                        NSJSONWritingSortedKeys
                error:&error
            ];

            if (!json)
                return fail(
                    error.localizedDescription, 10
                );

            fwrite(json.bytes, 1, json.length, stdout);
            fputc('\n', stdout);

        } @catch (NSException *exception) {
            return fail(
                exception.reason ?: @"Native exception",
                11
            );
        }

        return 0;
    }
}
