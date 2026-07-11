def clean_extension:
  {name: .name, isEnabled: .isEnabled}
  + (if .additionalExtensionProperties != null
     then {additionalExtensionProperties: .additionalExtensionProperties}
     else {}
     end);

.properties as $properties
| (($properties.extensions // []) | map(clean_extension)) as $current_extensions
| (if $enable_model_scanner == "true"
   then (($current_extensions | map(select(.name != "AIModelScanner")))
         + [{name: "AIModelScanner", isEnabled: "True"}])
   else $current_extensions
   end) as $model_extensions
| (if $enable_prompt_evidence == "true"
   then (($model_extensions | map(select(.name != "AIPromptEvidence")))
         + [{name: "AIPromptEvidence", isEnabled: "True"}])
   else $model_extensions
   end) as $extensions
| {
    properties:
      ({pricingTier: "Standard"}
       + (if ($properties.subPlan // "") != ""
          then {subPlan: $properties.subPlan}
          else {}
          end)
       + (if $properties.enforce != null
          then {enforce: $properties.enforce}
          else {}
          end)
       + (if ($extensions | length) > 0
          then {extensions: $extensions}
          else {}
          end))
  }
