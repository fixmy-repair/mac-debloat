#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

typedef struct { const char *cls; const char *sel; const char *expected; BOOL classMethod; } Contract;
int main(int argc, char **argv) {
    (void)argv;
    @autoreleasepool {
        if (argc != 1 || getuid() == 0 || geteuid() == 0) return 1;
        char build[128] = {0};
        size_t size = sizeof build;
        if (sysctlbyname("kern.osversion", build, &size, NULL, 0) ||
            !size || size > sizeof build || build[size-1] || strcmp(build,"26B118")) return 2;
        const char *paths[] = {
            "/System/Library/PrivateFrameworks/UnifiedAssetFramework.framework/UnifiedAssetFramework",
            "/System/Library/Frameworks/Speech.framework/Speech",
            "/System/Library/PrivateFrameworks/AssistantServices.framework/AssistantServices",
            "/System/Library/PrivateFrameworks/DataDeliveryServices.framework/DataDeliveryServices"
        };
        NSMutableDictionary *frameworks = [NSMutableDictionary dictionary];
        BOOL complete = YES;
        for (size_t i=0;i<sizeof paths/sizeof paths[0];i++) {
            BOOL loaded = dlopen(paths[i], RTLD_LOCAL | RTLD_NOW) != NULL;
            frameworks[@(paths[i])] = @(loaded);
            complete = complete && loaded;
        }
        const Contract contracts[] = {
            {"UAFAssetSetManager","sharedManager","@16@0:8",YES},
            {"UAFAssetSetManager","subscriptionsForSubscriber:","@24@0:8@16",NO},
            {"UAFAssetSetManager","subscribedUsagesForAssetSet:","@24@0:8@16",NO},
            {"UAFAssetSetManager","unsubscribe:subscriptionNames:user:userInitiated:queue:completion:","v60@0:8@16@24@32B40@44@?52",NO},
            {"UAFAssetSetManager","subscribe:subscriptions:user:userInitiated:queue:completion:","v60@0:8@16@24@32B40@44@?52",NO},
            {"DDSAssetCenter","sharedInstance","@16@0:8",YES},
            {"SFSpeechAssetManager","unsubscribeFromAssetsWithConfigs:clientIdentifier:completionHandler:","v40@0:8@16@24@?32",YES},
            {"SFEntitledAssetManager","unsubscribeFromAssetsWithConfigs:subscriberId:completionHandler:","v40@0:8@16@24@?32",YES},
            {"SFEntitledAssetManager","subscriptionNameForConfig:","@24@0:8@16",YES},
            {"SFEntitledAssetManager","assetSetUsageForConfig:","@24@0:8@16",YES},
            {"SFEntitledAssetManager","_assetSetSubscriptionWithConfig:expiration:","@32@0:8@16@24",YES},
            {"SFEntitledAssetConfig","initWithLanguage:assetType:","@32@0:8@16Q24",NO},
            {"DDSAssetCenter","removeAssertionWithIdentifier:assetType:","v32@0:8@16@24",NO},
            {"DDSAssetCenter","addAssertionsForAssetsWithQueries:policies:assertionIDs:clientID:","v48@0:8@16@24@32@40",NO},
            {"UAFAssetSetManager","unsubscribe:subscriptionNames:queue:completion:","v48@0:8@16@24@32@?40",NO},
            {"UAFAssetSetManager","subscribe:subscriptions:queue:completion:","v48@0:8@16@24@32@?40",NO}
        };
        NSMutableArray *results = [NSMutableArray array];
        for (size_t i=0;i<sizeof contracts/sizeof contracts[0];i++) {
            Contract c = contracts[i];
            Class cls = objc_lookUpClass(c.cls);
            SEL sel = sel_registerName(c.sel);
            Method m = cls ? (c.classMethod ? class_getClassMethod(cls,sel) : class_getInstanceMethod(cls,sel)) : NULL;
            const char *encoding = m ? method_getTypeEncoding(m) : NULL;
            BOOL match = encoding && c.expected && !strcmp(encoding,c.expected);
            complete = complete && encoding && (!c.expected || match);
            [results addObject:@{@"class":@(c.cls),@"selector":@(c.sel),@"classMethod":@(c.classMethod),
                @"encoding":encoding ? (id)@(encoding) : [NSNull null],
                @"expected":c.expected ? (id)@(c.expected) : [NSNull null],
                @"matchesExpected":c.expected ? (id)@(match) : [NSNull null]}];
        }
        NSData *json = [NSJSONSerialization dataWithJSONObject:@{@"schemaVersion":@1,@"build":@"26B118",
            @"frameworks":frameworks,@"contracts":results,@"inspectionComplete":@(complete),
            @"executionAuthorized":@NO} options:NSJSONWritingPrettyPrinted|NSJSONWritingSortedKeys error:NULL];
        if (!json) return 2;
        fwrite(json.bytes,1,json.length,stdout); fputc('\n',stdout);
        return complete ? 0 : 2;
    }
}
