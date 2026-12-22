#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <unistd.h>

typedef void (^UAFCompletion)(id result);

@interface NSObject (UAFPrivate)

+ (id)sharedManager;
- (BOOL)assetDeliveryReady;
- (id)subscriptionsForSubscriber:(NSString *)subscriber;
- (id)subscribedUsagesForAssetSet:(NSString *)assetSet;

- (void)unsubscribe:(NSString *)subscriber
  subscriptionNames:(NSArray<NSString *> *)names
               queue:(dispatch_queue_t)queue
          completion:(UAFCompletion)completion;

@end

static NSDictionary *allowedTargets(void)
{
    return @{
        @"com.apple.SiriTTSTrainingAgent": @[
            @"com.apple.siri.tts.training.en_US.natural"
        ],
        @"com.apple.siri.embeddedspeech": @[
            @"assistant.en_US",
            @"hammer.en_US"
        ],
        @"com.apple.intelligenceplatform.IntelligencePlatformComputeService": @[
            @"assistant.en_US",
            @"hammer.en_US"
        ],
        @"com.apple.siri.nl": @[
            @"system.language"
        ],
        @"siritts": @[
            @"com.apple.siri.tts.voice.en_US.nora.natural.premium"
        ],
        @"com.apple.siri.tts.voice.en_US.simone.neural.premium": @[
            @"com.apple.siri.tts.voice.en_US.simone.neural.premium"
        ]
    };
}

static void usage(void)
{
    puts("uafctl status");
    puts("uafctl subscriptions <subscriber>");
    puts("uafctl usages <asset-set>");
    puts("uafctl unsubscribe <subscriber> <subscription> [--apply]");
}

int main(int argc, const char *argv[])
{
    @autoreleasepool {
        if (argc < 2) {
            usage();
            return 0;
        }

        if (!dlopen(
            "/System/Library/PrivateFrameworks/"
            "UnifiedAssetFramework.framework/"
            "UnifiedAssetFramework",
            RTLD_NOW | RTLD_LOCAL)) {
            fprintf(stderr, "%s\n", dlerror());
            return 1;
        }

        Class cls = objc_getClass("UAFAssetSetManager");

        if (!cls || ![cls respondsToSelector:@selector(sharedManager)])
            return 2;

        id manager = [cls sharedManager];
        NSString *command = @(argv[1]);

        if ([command isEqualToString:@"status"] && argc == 2) {
            NSLog(@"Asset delivery ready: %@",
                  [manager assetDeliveryReady] ? @"YES" : @"NO");
            return 0;
        }

        if ([command isEqualToString:@"subscriptions"] && argc == 3) {
            NSLog(@"%@", [manager subscriptionsForSubscriber:@(argv[2])]);
            return 0;
        }

        if ([command isEqualToString:@"usages"] && argc == 3) {
            NSLog(@"%@", [manager subscribedUsagesForAssetSet:@(argv[2])]);
            return 0;
        }

        if (![command isEqualToString:@"unsubscribe"] ||
            (argc != 4 && argc != 5)) {
            usage();
            return 3;
        }

        NSString *subscriber = @(argv[2]);
        NSString *subscription = @(argv[3]);

        if (argc == 5 && strcmp(argv[4], "--apply") != 0)
            return 3;

        BOOL apply = argc == 5;

        if (![allowedTargets()[subscriber] containsObject:subscription]) {
            NSLog(@"Target not approved by removal policy.");
            return 4;
        }

        NSLog(@"Subscriber: %@", subscriber);
        NSLog(@"Subscription: %@", subscription);
        NSLog(@"Before: %@",
              [manager subscriptionsForSubscriber:subscriber]);

        if (!apply) {
            NSLog(@"DRY RUN: No changes requested.");
            return 0;
        }

        if (geteuid() == 0) {
            NSLog(@"Run as the current desktop user, not root.");
            return 5;
        }

        if (![manager assetDeliveryReady])
            return 6;

        SEL selector = @selector(
            unsubscribe:subscriptionNames:queue:completion:
        );

        if (![manager respondsToSelector:selector])
            return 7;

        dispatch_queue_t queue = dispatch_queue_create(
            "local.uafctl.completion", DISPATCH_QUEUE_SERIAL
        );

        dispatch_semaphore_t semaphore =
            dispatch_semaphore_create(0);

        __block id operationResult = nil;

        [manager unsubscribe:subscriber
            subscriptionNames:@[subscription]
            queue:queue
            completion:^(id result) {
                operationResult = result;
                dispatch_semaphore_signal(semaphore);
            }];

        if (dispatch_semaphore_wait(
            semaphore,
            dispatch_time(DISPATCH_TIME_NOW, 30LL * NSEC_PER_SEC)
        ) != 0) {
            NSLog(@"Timed out. Outcome unknown. Verify database.");
            return 8;
        }

        if (operationResult) {
            NSLog(@"Operation returned: %@", operationResult);
            return 9;
        }

        NSLog(@"Request completed without reported error.");
        NSLog(@"After: %@",
              [manager subscriptionsForSubscriber:subscriber]);

        return 0;
    }
}
